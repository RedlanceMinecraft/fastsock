/*
 * krun-proto/host_bench.c — macOS C client benchmarking:
 *   1) Direct libkrun virtio-vsock (/tmp/orb_krun_vsock.sock -> guest AF_VSOCK:17440)
 *   2) Native libkrun TSI TCP      (127.0.0.1:17441 -> guest AF_INET:17441)
 */

#define _DARWIN_C_SOURCE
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
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_UPTIME_RAW, &ts);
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

typedef struct { int fd; size_t total; } drain_t;

static void *drain_fn(void *arg) {
    drain_t *d = arg;
    uint8_t *buf = malloc(256 * 1024);
    size_t got = 0;
    while (got < d->total) {
        size_t w = d->total - got;
        if (w > 256 * 1024) w = 256 * 1024;
        ssize_t r = read(d->fd, buf, w);
        if (r <= 0) break;
        got += (size_t)r;
    }
    free(buf);
    return NULL;
}

static void bench_fd(const char *label, int fd) {
    const size_t BULK = 128 * 1024 * 1024; /* 128 MiB each way = 256 MiB duplex */
    uint8_t *chunk = malloc(256 * 1024);
    memset(chunk, 0x5A, 256 * 1024);

    drain_t da = { .fd = fd, .total = BULK };
    pthread_t th;
    uint64_t t0 = now_ns();
    pthread_create(&th, NULL, drain_fn, &da);
    size_t sent = 0;
    while (sent < BULK) {
        size_t n = BULK - sent;
        if (n > 256 * 1024) n = 256 * 1024;
        if (write_full(fd, chunk, n) < 0) break;
        sent += n;
    }
    pthread_join(th, NULL);
    uint64_t t1 = now_ns();

    double sec = (double)(t1 - t0) / 1e9;
    double mibs = ((double)BULK * 2.0 / (1024.0 * 1024.0)) / sec;
    double gbps = (mibs * 1024.0 * 1024.0 * 8.0) / 1e9;

    const int ITERS = 2000;
    uint8_t tx[1024], rx[1024];
    memset(tx, 0xA5, sizeof(tx));
    uint64_t *lats = malloc((size_t)ITERS * sizeof(uint64_t));
    for (int i = 0; i < 100; i++) {
        write_full(fd, tx, sizeof(tx));
        read_full(fd, rx, sizeof(rx));
    }
    for (int i = 0; i < ITERS; i++) {
        uint64_t rt0 = now_ns();
        write_full(fd, tx, sizeof(tx));
        read_full(fd, rx, sizeof(rx));
        lats[i] = now_ns() - rt0;
    }
    qsort(lats, (size_t)ITERS, sizeof(uint64_t), cmp_u64);
    double p50 = (double)lats[ITERS / 2] / 1000.0;
    double p99 = (double)lats[(ITERS * 99) / 100] / 1000.0;

    printf("%-34s | %7.0f MiB/s (%5.2f Gbps) | 1KiB RPC: p50=%6.1f us  p99=%6.1f us\n",
           label, mibs, gbps, p50, p99);
    free(lats);
    free(chunk);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    const char *vsock_path = (argc >= 2) ? argv[1] : "/tmp/orb_krun_vsock.sock";

    /* 1) Direct virtio-vsock */
    int ufd = socket(AF_UNIX, SOCK_STREAM, 0);
    int bsz = 2 * 1024 * 1024;
    setsockopt(ufd, SOL_SOCKET, SO_SNDBUF, &bsz, sizeof(bsz));
    setsockopt(ufd, SOL_SOCKET, SO_RCVBUF, &bsz, sizeof(bsz));
    struct sockaddr_un sun = {0};
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, vsock_path, sizeof(sun.sun_path) - 1);
    if (connect(ufd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
        bench_fd("libkrun Direct virtio-vsock", ufd);
    } else {
        perror("connect(vsock_path)");
    }
    close(ufd);

    /* 2) Native libkrun TSI TCP */
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(tfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(tfd, SOL_SOCKET, SO_SNDBUF, &bsz, sizeof(bsz));
    setsockopt(tfd, SOL_SOCKET, SO_RCVBUF, &bsz, sizeof(bsz));
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(17441);
    if (connect(tfd, (struct sockaddr *)&sin, sizeof(sin)) == 0) {
        bench_fd("libkrun TSI TCP (no virtio-net)", tfd);
    } else {
        perror("connect(TSI 17441)");
    }
    close(tfd);
    return 0;
}
