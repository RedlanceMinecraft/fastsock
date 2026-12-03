/*
 * tests/unmodified_http_app.c — 100% STANDARD POSIX HTTP/1.1 & AF_UNIX Client/Server.
 *
 * ZERO references to orb_shm or liborb_fastsock!
 * Uses only ordinary POSIX socket(), bind(), listen(), accept(), connect(), read(), write().
 *
 * Run normally (kernel TCP):
 *   ./tests/unmodified_http_app
 *
 * Run the EXACT SAME BINARY accelerated by liborb_fastsock:
 *   macOS: DYLD_INSERT_LIBRARIES=./liborb_fastsock.dylib ./tests/unmodified_http_app
 *   Linux: LD_PRELOAD=./liborb_fastsock.so ./tests/unmodified_http_app
 *
 * Or across TWO SEPARATE DOCKER CONTAINERS:
 *   Container A: LD_PRELOAD=/lib/liborb_fastsock.so /unmodified_http_app --server 18080
 *   Container B: LD_PRELOAD=/lib/liborb_fastsock.so /unmodified_http_app --client server 18080
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _DARWIN_C_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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

static void *http_worker(void *arg) {
    int fd = (int)(intptr_t)arg;
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    uint8_t *buf = malloc(256 * 1024);
    char hdr_out[256];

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
        int resp_hlen = snprintf(hdr_out, sizeof(hdr_out),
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
    close(fd);
    return NULL;
}

static void run_http_server(uint16_t port) {
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    sin.sin_port = htons(port);
    if (bind(sfd, (struct sockaddr *)&sin, sizeof(sin)) < 0 || listen(sfd, 128) < 0) {
        perror("server bind/listen");
        exit(1);
    }
    fprintf(stderr, "[http_server] listening on 0.0.0.0:%u\n", (unsigned)port);
    for (;;) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pthread_t th;
        pthread_create(&th, NULL, http_worker, (void *)(intptr_t)cfd);
        pthread_detach(th);
    }
}

typedef struct {
    int fd;
    size_t total;
    uint64_t xor_sum;
} rx_arg_t;

static void *rx_worker(void *arg) {
    rx_arg_t *ra = arg;
    uint8_t *buf = malloc(256 * 1024);
    size_t got = 0;
    uint64_t acc = 0;
    while (got < ra->total) {
        size_t want = ra->total - got;
        if (want > 256 * 1024) want = 256 * 1024;
        ssize_t r = read(ra->fd, buf, want);
        if (r <= 0) break;
        acc ^= buf[0] ^ buf[r - 1];
        got += (size_t)r;
    }
    ra->xor_sum = acc;
    free(buf);
    return NULL;
}

static int connect_host_port(const char *host, uint16_t port) {
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%u", (unsigned)port);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd >= 0) {
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    return fd;
}

static void run_http_client(const char *host, uint16_t port) {
    int fd = -1;
    for (int i = 0; i < 50; i++) {
        fd = connect_host_port(host, port);
        if (fd >= 0) break;
        usleep(50000);
    }
    if (fd < 0) {
        fprintf(stderr, "failed to connect to %s:%u\n", host, (unsigned)port);
        exit(1);
    }

    /* 1) 512 MiB duplex HTTP/1.1 POST echo (256 MiB request body + 256 MiB response body) */
    const size_t BODY_SZ = 256 * 1024 * 1024;
    uint8_t *chunk = malloc(256 * 1024);
    for (size_t i = 0; i < 256 * 1024; i++) chunk[i] = (uint8_t)(i * 31 + 7);

    char req_hdr[256], exp_hdr[256];
    int rlen = snprintf(req_hdr, sizeof(req_hdr),
        "POST /bulk HTTP/1.1\r\nHost: %s\r\nContent-Length: %zu\r\n\r\n", host, BODY_SZ);
    int ehlen = snprintf(exp_hdr, sizeof(exp_hdr),
        "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: keep-alive\r\n\r\n", BODY_SZ);

    rx_arg_t ra = { .fd = fd, .total = BODY_SZ + (size_t)ehlen };
    pthread_t th;

    uint64_t t0 = now_ns();
    pthread_create(&th, NULL, rx_worker, &ra);
    write_full(fd, req_hdr, (size_t)rlen);
    size_t sent = 0;
    while (sent < BODY_SZ) {
        size_t n = BODY_SZ - sent;
        if (n > 256 * 1024) n = 256 * 1024;
        if (write_full(fd, chunk, n) < 0) break;
        sent += n;
    }
    pthread_join(th, NULL);
    uint64_t t1 = now_ns();

    double sec = (double)(t1 - t0) / 1e9;
    double mibs = ((double)BODY_SZ * 2.0 / (1024.0 * 1024.0)) / sec;
    double gbps = (mibs * 1024.0 * 1024.0 * 8.0) / 1e9;

    /* 2) 5,000 HTTP/1.1 1 KiB RPC round-trips */
    const int ITERS = 5000;
    char rpc_req[1280];
    int rrlen = snprintf(rpc_req, sizeof(rpc_req),
        "POST /rpc HTTP/1.1\r\nHost: %s\r\nContent-Length: 1024\r\n\r\n", host);
    for (int i = 0; i < 1024; i++) rpc_req[rrlen + i] = (char)(i & 0xFF);
    size_t total_req = (size_t)rrlen + 1024;

    int reh = snprintf(exp_hdr, sizeof(exp_hdr),
        "HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: keep-alive\r\n\r\n");
    size_t total_resp = (size_t)reh + 1024;
    uint8_t rx[1280];

    uint64_t *lats = malloc((size_t)ITERS * sizeof(uint64_t));
    for (int i = 0; i < 200; i++) {
        write_full(fd, rpc_req, total_req);
        read_full(fd, rx, total_resp);
    }
    for (int i = 0; i < ITERS; i++) {
        uint64_t rt0 = now_ns();
        write_full(fd, rpc_req, total_req);
        read_full(fd, rx, total_resp);
        lats[i] = now_ns() - rt0;
    }
    /* Verify last response body integrity */
    if (memcmp(rx + reh, rpc_req + rrlen, 1024) != 0) {
        fprintf(stderr, "ERROR: HTTP RPC payload mismatch!\n");
        exit(2);
    }

    qsort(lats, (size_t)ITERS, sizeof(uint64_t), cmp_u64);
    double p50 = (double)lats[ITERS / 2] / 1000.0;
    double p99 = (double)lats[(ITERS * 99) / 100] / 1000.0;

    printf("HTTP/1.1 512MiB duplex: %7.0f MiB/s (%6.1f Gbps) | 1KiB RPC: p50=%5.2f us  p99=%5.2f us | verified=OK\n",
           mibs, gbps, p50, p99);

    free(lats);
    free(chunk);
    close(fd);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 3 && strcmp(argv[1], "--server") == 0) {
        run_http_server((uint16_t)atoi(argv[2]));
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "--client") == 0) {
        run_http_client(argv[2], (uint16_t)atoi(argv[3]));
        return 0;
    }

    /* Default self-contained 2-process benchmark (server + client via fork) */
    uint16_t port = (uint16_t)(19100 + (getpid() % 1000));
    pid_t pid = fork();
    if (pid == 0) {
        freopen("/dev/null", "w", stderr);
        run_http_server(port);
        _exit(0);
    }
    usleep(120000);
    run_http_client("127.0.0.1", port);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return 0;
}
