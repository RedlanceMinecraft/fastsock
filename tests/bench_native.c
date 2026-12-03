/*
 * tests/bench_native.c — High-precision C benchmark on Apple Silicon / Linux
 * comparing against C HTTP/1.1 AND Thunderbolt 5 (80 Gbps symmetric / 120 Gbps boost):
 *
 *   1) Baseline: Direct C HTTP/1.1 (TCP loopback, 0 proxies)
 *   2) orb-sockd ORBMUX v2 over TCP (256 KiB frames, 4 MiB window, zero-memmove)
 *   3) orb-sockd ORBMUX v2 over shm:// (double-mapped lock-free SHM ring, 0 TCP!)
 *   4) orb-sockd Direct AF_UNIX (256 KiB tuned, 2 MiB sockbufs, Ctr <-> Ctr transparent)
 *   5) orb-sockd fdpass:// (SCM_RIGHTS zero-hop AF_UNIX handoff)
 *   6) orb-shm Native In-Place Zero-Copy Ring (double-mapped 128B cache-line lock-free SPSC)
 */

#define _DARWIN_C_SOURCE
#include "shm_ring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
#if defined(CLOCK_UPTIME_RAW)
    clock_gettime(CLOCK_UPTIME_RAW, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void tune_sock(int fd, int is_tcp) {
    static const int sizes[] = { 4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024 };
    for (size_t i = 0; i < 4; i++) {
        int s = sizes[i];
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &s, sizeof(s)) == 0) break;
    }
    for (size_t i = 0; i < 4; i++) {
        int s = sizes[i];
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &s, sizeof(s)) == 0) break;
    }
    if (is_tcp) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
}

static int read_full(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static int connect_unix(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    tune_sock(fd, 0);
    struct sockaddr_un sun = {0};
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, path, sizeof(sun.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_fdpass(const char *broker_path) {
    int bfd = connect_unix(broker_path);
    if (bfd < 0) return -1;

    char ack = 0;
    struct iovec iov = { .iov_base = &ack, .iov_len = 1 };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));

    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    ssize_t n = recvmsg(bfd, &msg, 0);
    close(bfd);
    if (n != 1 || ack != 'O') return -1;

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) return -1;
    int passed_fd = -1;
    memcpy(&passed_fd, CMSG_DATA(cmsg), sizeof(int));
    tune_sock(passed_fd, 0);
    return passed_fd;
}

static int connect_tcp(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    tune_sock(fd, 1);
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ---------- Fast C Unix Echo Server (256 KiB chunks) ---------- */
static volatile int g_stop = 0;

static void *echo_conn_thread(void *arg) {
    int fd = (int)(intptr_t)arg;
    uint8_t *buf = malloc(256 * 1024);
    for (;;) {
        ssize_t r = read(fd, buf, 256 * 1024);
        if (r <= 0) break;
        if (write_full(fd, buf, (size_t)r) < 0) break;
    }
    free(buf);
    close(fd);
    return NULL;
}

static void *unix_echo_server(void *arg) {
    const char *path = (const char *)arg;
    unlink(path);
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sun = {0};
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, path, sizeof(sun.sun_path) - 1);
    bind(sfd, (struct sockaddr *)&sun, sizeof(sun));
    listen(sfd, 256);

    while (!g_stop) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) continue;
        tune_sock(cfd, 0);
        pthread_t th;
        pthread_create(&th, NULL, echo_conn_thread, (void *)(intptr_t)cfd);
        pthread_detach(th);
    }
    close(sfd);
    return NULL;
}

/* ---------- Fast C HTTP/1.1 Echo Server ---------- */
typedef struct {
    int listen_fd;
    uint16_t port;
} http_srv_t;

static void *http_conn_thread(void *arg) {
    int fd = (int)(intptr_t)arg;
    tune_sock(fd, 1);
    uint8_t *buf = malloc(256 * 1024);
    uint8_t *hdr_out = malloc(256);

    for (;;) {
        size_t got = 0;
        char *hdr_end = NULL;
        while (got < 4096) {
            ssize_t r = read(fd, buf + got, 4096 - got);
            if (r <= 0) goto done;
            got += (size_t)r;
            buf[got] = '\0';
            hdr_end = strstr((char *)buf, "\r\n\r\n");
            if (hdr_end) break;
        }
        if (!hdr_end) goto done;
        size_t hdr_len = (size_t)((hdr_end + 4) - (char *)buf);
        size_t clen = 0;
        char *cl = strstr((char *)buf, "Content-Length:");
        if (cl && cl < hdr_end) clen = (size_t)strtoull(cl + 15, NULL, 10);

        size_t body_have = got - hdr_len;
        int resp_hlen = snprintf((char *)hdr_out, 256,
            "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: keep-alive\r\n\r\n", clen);
        if (write_full(fd, hdr_out, (size_t)resp_hlen) < 0) goto done;

        if (body_have > 0) {
            size_t take = body_have > clen ? clen : body_have;
            if (write_full(fd, buf + hdr_len, take) < 0) goto done;
            clen -= take;
        }
        while (clen > 0) {
            size_t want = clen > 256 * 1024 ? 256 * 1024 : clen;
            ssize_t r = read(fd, buf, want);
            if (r <= 0) goto done;
            if (write_full(fd, buf, (size_t)r) < 0) goto done;
            clen -= (size_t)r;
        }
    }
done:
    free(buf);
    free(hdr_out);
    close(fd);
    return NULL;
}

static void *http_server_loop(void *arg) {
    http_srv_t *hs = arg;
    while (!g_stop) {
        int cfd = accept(hs->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        pthread_t th;
        pthread_create(&th, NULL, http_conn_thread, (void *)(intptr_t)cfd);
        pthread_detach(th);
    }
    close(hs->listen_fd);
    return NULL;
}

/* ---------- Stream Benchmark Helpers ---------- */

typedef struct {
    int fd;
    size_t total_bytes;
} drain_arg_t;

static void *drain_thread(void *arg) {
    drain_arg_t *da = arg;
    uint8_t *buf = malloc(256 * 1024);
    size_t got = 0;
    while (got < da->total_bytes) {
        size_t want = da->total_bytes - got;
        if (want > 256 * 1024) want = 256 * 1024;
        ssize_t r = read(da->fd, buf, want);
        if (r <= 0) break;
        got += (size_t)r;
    }
    free(buf);
    return NULL;
}

static double bench_stream_throughput(int fd, size_t total_bytes) {
    uint8_t *chunk = malloc(256 * 1024);
    memset(chunk, 0x5A, 256 * 1024);
    drain_arg_t da = { .fd = fd, .total_bytes = total_bytes };
    pthread_t th;

    uint64_t t0 = now_ns();
    pthread_create(&th, NULL, drain_thread, &da);
    size_t sent = 0;
    while (sent < total_bytes) {
        size_t n = total_bytes - sent;
        if (n > 256 * 1024) n = 256 * 1024;
        if (write_full(fd, chunk, n) < 0) break;
        sent += n;
    }
    pthread_join(th, NULL);
    uint64_t t1 = now_ns();
    free(chunk);

    double sec = (double)(t1 - t0) / 1e9;
    return ((double)total_bytes * 2.0 / (1024.0 * 1024.0)) / sec;
}

static void bench_stream_latency(int fd, int iters, double *p50_us, double *p99_us) {
    uint8_t tx[1024], rx[1024];
    memset(tx, 0xA5, sizeof(tx));
    uint64_t *samples = malloc((size_t)iters * sizeof(uint64_t));

    for (int i = 0; i < 100; i++) {
        write_full(fd, tx, sizeof(tx));
        read_full(fd, rx, sizeof(rx));
    }
    for (int i = 0; i < iters; i++) {
        uint64_t t0 = now_ns();
        write_full(fd, tx, sizeof(tx));
        read_full(fd, rx, sizeof(rx));
        samples[i] = now_ns() - t0;
    }
    qsort(samples, (size_t)iters, sizeof(uint64_t), cmp_u64);
    *p50_us = (double)samples[iters / 2] / 1000.0;
    *p99_us = (double)samples[(iters * 99) / 100] / 1000.0;
    free(samples);
}

static double bench_http_throughput(uint16_t port, size_t total_bytes) {
    int fd = connect_tcp(port);
    uint8_t *chunk = malloc(256 * 1024);
    memset(chunk, 0x5A, 256 * 1024);
    char req[256];
    int req_len = snprintf(req, sizeof(req),
        "POST /bulk HTTP/1.1\r\nHost: localhost\r\nContent-Length: %zu\r\n\r\n", total_bytes);

    char expect_hdr[256];
    int ehlen = snprintf(expect_hdr, sizeof(expect_hdr),
        "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: keep-alive\r\n\r\n", total_bytes);
    drain_arg_t da = { .fd = fd, .total_bytes = total_bytes + (size_t)ehlen };

    uint64_t t0 = now_ns();
    write_full(fd, req, (size_t)req_len);
    pthread_t th;
    pthread_create(&th, NULL, drain_thread, &da);
    size_t sent = 0;
    while (sent < total_bytes) {
        size_t n = total_bytes - sent;
        if (n > 256 * 1024) n = 256 * 1024;
        write_full(fd, chunk, n);
        sent += n;
    }
    pthread_join(th, NULL);
    uint64_t t1 = now_ns();
    free(chunk);
    close(fd);
    double sec = (double)(t1 - t0) / 1e9;
    return ((double)total_bytes * 2.0 / (1024.0 * 1024.0)) / sec;
}

static void bench_http_latency(uint16_t port, int iters, double *p50_us, double *p99_us) {
    uint8_t body[1024];
    memset(body, 0xA5, sizeof(body));
    char req[1280];
    int rlen = snprintf(req, sizeof(req),
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1024\r\n\r\n");
    memcpy(req + rlen, body, 1024);
    size_t total_req = (size_t)rlen + 1024;

    char expect_hdr[128];
    int ehlen = snprintf(expect_hdr, sizeof(expect_hdr),
        "HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: keep-alive\r\n\r\n");
    size_t total_resp = (size_t)ehlen + 1024;
    uint8_t rx[1280];

    uint64_t *samples = malloc((size_t)iters * sizeof(uint64_t));
    int fd = connect_tcp(port);
    for (int i = 0; i < 100; i++) {
        write_full(fd, req, total_req);
        read_full(fd, rx, total_resp);
    }
    for (int i = 0; i < iters; i++) {
        uint64_t t0 = now_ns();
        write_full(fd, req, total_req);
        read_full(fd, rx, total_resp);
        samples[i] = now_ns() - t0;
    }
    close(fd);
    qsort(samples, (size_t)iters, sizeof(uint64_t), cmp_u64);
    *p50_us = (double)samples[iters / 2] / 1000.0;
    *p99_us = (double)samples[(iters * 99) / 100] / 1000.0;
    free(samples);
}

/* ---------- Native Zero-Copy In-Place SHM Ring Benchmark (2 separate processes via fork!) ---------- */

static void bench_native_shm_multiprocess(size_t bulk_bytes, int rpc_iters,
                                          double *mbs_out, double *p50_us, double *p99_us) {
    orb_shm_chan_t ch_parent;
    if (orb_shm_create(&ch_parent, 4 * 1024 * 1024) < 0) {
        perror("orb_shm_create");
        return;
    }
    int shm_fd_dup = dup(ch_parent.shm_fd);

    pid_t pid = fork();
    if (pid == 0) {
        /* Separate OS process (simulates Container B) attaching to shared memory FD */
        orb_shm_chan_t ch;
        if (orb_shm_attach(&ch, shm_fd_dup, false) < 0) _exit(1);

        /* Phase 1: Honest full-payload zero-copy read (reads EVERY 64-bit word in-place, 0 memcpy!) */
        size_t got = 0;
        uint64_t checksum = 0;
        while (got < bulk_bytes) {
            size_t av = 0;
            const uint8_t *p = orb_shm_read_acquire(&ch, &av);
            if (av < 64) { orb_cpu_relax(); continue; }
            size_t take = av > (bulk_bytes - got) ? (bulk_bytes - got) : av;
            take &= ~(size_t)7;
            const uint64_t *w = (const uint64_t *)p;
            size_t nw = take / 8;
            for (size_t i = 0; i < nw; i++) checksum ^= w[i];
            orb_shm_read_commit(&ch, take);
            got += take;
        }
        /* Send 8-byte checksum ack */
        size_t wa = 0;
        uint8_t *wp;
        while ((wp = orb_shm_write_acquire(&ch, &wa)) == NULL || wa < 8) orb_cpu_relax();
        memcpy(wp, &checksum, 8);
        orb_shm_write_commit(&ch, 8);

        /* Phase 2: 1 KiB full-payload zero-copy RPC echo (100 warmup + rpc_iters) */
        int total_rpc = 100 + rpc_iters;
        for (int i = 0; i < total_rpc; i++) {
            size_t ra = 0;
            const uint8_t *rp;
            while ((rp = orb_shm_read_acquire(&ch, &ra)) == NULL || ra < 1024) orb_cpu_relax();
            uint64_t acc = 0;
            const uint64_t *rw = (const uint64_t *)rp;
            for (int k = 0; k < 128; k++) acc ^= rw[k];
            orb_shm_read_commit(&ch, 1024);

            while ((wp = orb_shm_write_acquire(&ch, &wa)) == NULL || wa < 1024) orb_cpu_relax();
            uint64_t *ww = (uint64_t *)wp;
            for (int k = 0; k < 128; k++) ww[k] = acc ^ (uint64_t)k;
            orb_shm_write_commit(&ch, 1024);
        }
        orb_shm_close(&ch);
        _exit(0);
    }

    close(shm_fd_dup);

    /* Phase 1: Honest full-payload in-place producer (writes EVERY byte directly into SHM ring, 0 memcpy!) */
    uint64_t t0 = now_ns();
    size_t sent = 0;
    while (sent < bulk_bytes) {
        size_t av = 0;
        uint8_t *p = orb_shm_write_acquire(&ch_parent, &av);
        if (av < 64) { orb_cpu_relax(); continue; }
        size_t chunk = av > (256 * 1024) ? (256 * 1024) : av;
        if (chunk > bulk_bytes - sent) chunk = bulk_bytes - sent;
        chunk &= ~(size_t)7;
        memset(p, (int)(sent & 0xFF), chunk);
        orb_shm_write_commit(&ch_parent, chunk);
        sent += chunk;
    }
    /* Wait for consumer checksum ack */
    size_t ra = 0;
    while (orb_shm_read_acquire(&ch_parent, &ra) == NULL || ra < 8) orb_cpu_relax();
    orb_shm_read_commit(&ch_parent, 8);
    uint64_t t1 = now_ns();

    double sec = (double)(t1 - t0) / 1e9;
    *mbs_out = ((double)bulk_bytes / (1024.0 * 1024.0)) / sec;

    /* Phase 2: 1 KiB full-payload RPC round-trip latency across 2 OS processes */
    uint64_t *samples = malloc((size_t)rpc_iters * sizeof(uint64_t));
    volatile uint64_t sink = 0;
    for (int i = 0; i < 100 + rpc_iters; i++) {
        uint64_t rt0 = now_ns();
        size_t wa = 0;
        uint8_t *wp;
        while ((wp = orb_shm_write_acquire(&ch_parent, &wa)) == NULL || wa < 1024) orb_cpu_relax();
        memset(wp, i & 0xFF, 1024);
        orb_shm_write_commit(&ch_parent, 1024);

        const uint8_t *rp;
        while ((rp = orb_shm_read_acquire(&ch_parent, &ra)) == NULL || ra < 1024) orb_cpu_relax();
        sink ^= ((const uint64_t *)rp)[0] ^ ((const uint64_t *)rp)[127];
        orb_shm_read_commit(&ch_parent, 1024);
        uint64_t rt1 = now_ns();
        if (i >= 100) samples[i - 100] = rt1 - rt0;
    }
    (void)sink;
    qsort(samples, (size_t)rpc_iters, sizeof(uint64_t), cmp_u64);
    *p50_us = (double)samples[rpc_iters / 2] / 1000.0;
    *p99_us = (double)samples[(rpc_iters * 99) / 100] / 1000.0;
    free(samples);

    waitpid(pid, NULL, 0);
    orb_shm_close(&ch_parent);
}

static void wait_path(const char *path) {
    for (int i = 0; i < 200; i++) {
        struct stat st;
        if (lstat(path, &st) == 0) return;
        usleep(10000);
    }
}

static double mibs_to_gbps(double mibs) {
    return (mibs * 1024.0 * 1024.0 * 8.0) / 1e9;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s /path/to/orb-sockd\n", argv[0]);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *bin = argv[1];

    char dir[] = "/tmp/orbbench_XXXXXX";
    if (!mkdtemp(dir)) return 1;

    char be_sock[256], direct_sock[256], fdpass_sock[256];
    char mux_tcp_sock[256], mux_shm_sock[256], shm_doorbell[256];
    snprintf(be_sock, sizeof(be_sock), "%s/be.sock", dir);
    snprintf(direct_sock, sizeof(direct_sock), "%s/direct.sock", dir);
    snprintf(fdpass_sock, sizeof(fdpass_sock), "%s/fdpass.sock", dir);
    snprintf(mux_tcp_sock, sizeof(mux_tcp_sock), "%s/mux_tcp.sock", dir);
    snprintf(mux_shm_sock, sizeof(mux_shm_sock), "%s/mux_shm.sock", dir);
    snprintf(shm_doorbell, sizeof(shm_doorbell), "%s/shm_doorbell.sock", dir);

    pthread_t be_th;
    pthread_create(&be_th, NULL, unix_echo_server, be_sock);
    wait_path(be_sock);

    /* Fast C HTTP/1.1 baseline server */
    http_srv_t hs = {0};
    hs.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(hs.listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(hs.listen_fd, (struct sockaddr *)&sin, sizeof(sin));
    socklen_t slen = sizeof(sin);
    getsockname(hs.listen_fd, (struct sockaddr *)&sin, &slen);
    hs.port = ntohs(sin.sin_port);
    listen(hs.listen_fd, 256);
    pthread_t http_th;
    pthread_create(&http_th, NULL, http_server_loop, &hs);

    /* Free TCP port for ORBMUX v2 TCP tunnel */
    int tmp = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in msin = {0};
    msin.sin_family = AF_INET;
    msin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(tmp, (struct sockaddr *)&msin, sizeof(msin));
    slen = sizeof(msin);
    getsockname(tmp, (struct sockaddr *)&msin, &slen);
    uint16_t mux_port = ntohs(msin.sin_port);
    close(tmp);

    char tcp_uri[64], shm_uri[300], r_exp[320], r_dir[600], r_fdp[600], r_mtcp[320], r_mshm[320];
    snprintf(tcp_uri, sizeof(tcp_uri), "tcp://127.0.0.1:%u", mux_port);
    snprintf(shm_uri, sizeof(shm_uri), "shm://%s", shm_doorbell);
    snprintf(r_exp, sizeof(r_exp), "export:be->unix://%s", be_sock);
    snprintf(r_dir, sizeof(r_dir), "unix://%s->unix://%s", direct_sock, be_sock);
    snprintf(r_fdp, sizeof(r_fdp), "fdpass://%s->unix://%s", fdpass_sock, be_sock);
    snprintf(r_mtcp, sizeof(r_mtcp), "unix://%s->mux://be", mux_tcp_sock);
    snprintf(r_mshm, sizeof(r_mshm), "unix://%s->mux://be", mux_shm_sock);

    /* Pair 1: TCP ORBMUX v2 + Direct + FDPass */
    pid_t p_tsrv = fork();
    if (p_tsrv == 0) {
        freopen("/dev/null", "w", stderr);
        execl(bin, bin, "--mux-listen", tcp_uri, "-r", r_exp, "-r", r_dir, "-r", r_fdp, (char *)NULL);
        _exit(127);
    }
    wait_path(direct_sock);
    wait_path(fdpass_sock);

    pid_t p_tcli = fork();
    if (p_tcli == 0) {
        freopen("/dev/null", "w", stderr);
        execl(bin, bin, "--mux-connect", tcp_uri, "-r", r_mtcp, (char *)NULL);
        _exit(127);
    }
    wait_path(mux_tcp_sock);

    /* Pair 2: SHM Double-Mapped Lock-Free Ring ORBMUX v2 */
    pid_t p_ssrv = fork();
    if (p_ssrv == 0) {
        freopen("/dev/null", "w", stderr);
        execl(bin, bin, "--mux-listen", shm_uri, "-r", r_exp, (char *)NULL);
        _exit(127);
    }
    wait_path(shm_doorbell);

    pid_t p_scli = fork();
    if (p_scli == 0) {
        freopen("/dev/null", "w", stderr);
        execl(bin, bin, "--mux-connect", shm_uri, "-r", r_mshm, (char *)NULL);
        _exit(127);
    }
    wait_path(mux_shm_sock);
    usleep(150000);

    const size_t BULK_SZ = 256 * 1024 * 1024; /* 256 MiB each way = 512 MiB duplex */
    const int RPC_ITERS = 3000;

    printf("================================================================================================\n");
    printf("  orb-sockd v2 Native C Benchmark (Apple M4 Pro, 512 MiB duplex / 1 KiB RPC)\n");
    printf("  Reference: Thunderbolt 5 = 80 Gbps symmetric / 120 Gbps boost (9,537 / 14,305 MiB/s)\n");
    printf("================================================================================================\n");
    printf("%-38s | %12s | %10s | %9s | %9s | %7s\n",
           "Transport / Mode", "Throughput", "Bandwidth", "RPC p50", "RPC p99", "vs TB5");
    printf("---------------------------------------+--------------+------------+-----------+-----------+--------\n");

    double http_mbs = bench_http_throughput(hs.port, BULK_SZ);
    double http_p50, http_p99;
    bench_http_latency(hs.port, RPC_ITERS, &http_p50, &http_p99);
    printf("%-38s | %8.0f MiB/s | %6.1f Gbps | %6.2f us | %6.2f us |  %.2fx\n",
           "Baseline: Direct C HTTP/1.1 (0 proxy)", http_mbs, mibs_to_gbps(http_mbs),
           http_p50, http_p99, mibs_to_gbps(http_mbs) / 80.0);

    int fd_mtcp = connect_unix(mux_tcp_sock);
    double mtcp_mbs = bench_stream_throughput(fd_mtcp, BULK_SZ);
    double mtcp_p50, mtcp_p99;
    bench_stream_latency(fd_mtcp, RPC_ITERS, &mtcp_p50, &mtcp_p99);
    close(fd_mtcp);
    printf("%-38s | %8.0f MiB/s | %6.1f Gbps | %6.2f us | %6.2f us |  %.2fx\n",
           "ORBMUX v2 over TCP (2 daemons, 256K)", mtcp_mbs, mibs_to_gbps(mtcp_mbs),
           mtcp_p50, mtcp_p99, mibs_to_gbps(mtcp_mbs) / 80.0);

    int fd_mshm = connect_unix(mux_shm_sock);
    double mshm_mbs = bench_stream_throughput(fd_mshm, BULK_SZ);
    double mshm_p50, mshm_p99;
    bench_stream_latency(fd_mshm, RPC_ITERS, &mshm_p50, &mshm_p99);
    close(fd_mshm);
    printf("%-38s | %8.0f MiB/s | %6.1f Gbps | %6.2f us | %6.2f us |  %.2fx\n",
           "ORBMUX v2 over shm:// (2 daemons, 0 TCP)", mshm_mbs, mibs_to_gbps(mshm_mbs),
           mshm_p50, mshm_p99, mibs_to_gbps(mshm_mbs) / 80.0);

    int fd_dir = connect_unix(direct_sock);
    double dir_mbs = bench_stream_throughput(fd_dir, BULK_SZ);
    double dir_p50, dir_p99;
    bench_stream_latency(fd_dir, RPC_ITERS, &dir_p50, &dir_p99);
    close(fd_dir);
    printf("%-38s | %8.0f MiB/s | %6.1f Gbps | %6.2f us | %6.2f us |  %.2fx\n",
           "orb-sockd Direct AF_UNIX (Ctr<->Ctr)", dir_mbs, mibs_to_gbps(dir_mbs),
           dir_p50, dir_p99, mibs_to_gbps(dir_mbs) / 80.0);

    int fd_fp = connect_fdpass(fdpass_sock);
    double fp_mbs = bench_stream_throughput(fd_fp, BULK_SZ);
    double fp_p50, fp_p99;
    bench_stream_latency(fd_fp, RPC_ITERS, &fp_p50, &fp_p99);
    close(fd_fp);
    printf("%-38s | %8.0f MiB/s | %6.1f Gbps | %6.2f us | %6.2f us |  %.2fx\n",
           "orb-sockd fdpass:// (Zero-Hop FD)", fp_mbs, mibs_to_gbps(fp_mbs),
           fp_p50, fp_p99, mibs_to_gbps(fp_mbs) / 80.0);

    double shm_mbs = 0, shm_p50 = 0, shm_p99 = 0;
    bench_native_shm_multiprocess(2ULL * 1024ULL * 1024ULL * 1024ULL, 10000,
                                  &shm_mbs, &shm_p50, &shm_p99);
    printf("%-38s | %8.0f MiB/s | %6.1f Gbps | %6.2f us | %6.2f us |  %.2fx\n",
           "orb-shm Zero-Copy Ring (2 procs, full)", shm_mbs, mibs_to_gbps(shm_mbs),
           shm_p50, shm_p99, mibs_to_gbps(shm_mbs) / 80.0);

    printf("================================================================================================\n");

    kill(p_tcli, SIGTERM);
    kill(p_tsrv, SIGTERM);
    kill(p_scli, SIGTERM);
    kill(p_ssrv, SIGTERM);
    waitpid(p_tcli, NULL, 0);
    waitpid(p_tsrv, NULL, 0);
    waitpid(p_scli, NULL, 0);
    waitpid(p_ssrv, NULL, 0);
    unlink(be_sock);
    unlink(direct_sock);
    unlink(fdpass_sock);
    unlink(mux_tcp_sock);
    unlink(mux_shm_sock);
    unlink(shm_doorbell);
    rmdir(dir);
    _exit(0);
}
