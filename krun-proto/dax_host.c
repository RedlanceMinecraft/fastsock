/*
 * krun-proto/dax_host.c — macOS host benchmark for cross-VM shared-memory SPSC ring
 * over libkrun virtio-fs DAX (hv_vm_map). Zero syscalls, zero VM-exits on data path!
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define RING_CAP   (1u << 20) /* 1 MiB per direction */
#define RING_MASK  (RING_CAP - 1u)
#define HDR_SIZE   4096u
#define FILE_SIZE  (4u << 20) /* 4 MiB */

typedef struct {
    _Alignas(128) _Atomic uint64_t h2g_w;
    _Alignas(128) _Atomic uint64_t h2g_r;
    _Alignas(128) _Atomic uint64_t g2h_w;
    _Alignas(128) _Atomic uint64_t g2h_r;
    _Alignas(128) _Atomic uint64_t ready;
} shm_hdr_t;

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

static void ring_write(shm_hdr_t *hdr, uint8_t *buf, uint64_t *wpos, uint64_t *cached_r,
                       const uint8_t *src, size_t len) {
    size_t done = 0;
    while (done < len) {
        uint64_t free = RING_CAP - (*wpos - *cached_r);
        if (free == 0) {
            *cached_r = atomic_load_explicit(&hdr->h2g_r, memory_order_acquire);
            continue;
        }
        size_t chunk = len - done;
        if (chunk > free) chunk = (size_t)free;
        size_t off = (size_t)(*wpos & RING_MASK);
        size_t first = RING_CAP - off;
        if (first >= chunk) {
            memcpy(buf + off, src + done, chunk);
        } else {
            memcpy(buf + off, src + done, first);
            memcpy(buf, src + done + first, chunk - first);
        }
        *wpos += chunk;
        done += chunk;
        atomic_store_explicit(&hdr->h2g_w, *wpos, memory_order_release);
    }
}

static void ring_read(shm_hdr_t *hdr, const uint8_t *buf, uint64_t *rpos, uint64_t *cached_w,
                      uint8_t *dst, size_t len) {
    size_t done = 0;
    while (done < len) {
        uint64_t avail = *cached_w - *rpos;
        if (avail == 0) {
            *cached_w = atomic_load_explicit(&hdr->g2h_w, memory_order_acquire);
            continue;
        }
        size_t chunk = len - done;
        if (chunk > avail) chunk = (size_t)avail;
        size_t off = (size_t)(*rpos & RING_MASK);
        size_t first = RING_CAP - off;
        if (first >= chunk) {
            memcpy(dst + done, buf + off, chunk);
        } else {
            memcpy(dst + done, buf + off, first);
            memcpy(dst + done + first, buf, chunk - first);
        }
        *rpos += chunk;
        done += chunk;
        atomic_store_explicit(&hdr->g2h_r, *rpos, memory_order_release);
    }
}

typedef struct {
    shm_hdr_t *hdr;
    const uint8_t *g2h;
    size_t total;
    uint64_t rpos;
    uint64_t checksum_ok;
} reader_arg_t;

static void *reader_fn(void *arg) {
    reader_arg_t *ra = arg;
    uint8_t *tmp = malloc(256 * 1024);
    uint64_t cached_w = 0;
    size_t got = 0;
    uint64_t ok = 1;
    uint64_t seq = 0;
    while (got < ra->total) {
        size_t n = ra->total - got;
        if (n > 256 * 1024) n = 256 * 1024;
        ring_read(ra->hdr, ra->g2h, &ra->rpos, &cached_w, tmp, n);
        uint8_t expect = (uint8_t)(seq & 0xFF);
        if (tmp[0] != expect || tmp[n / 2] != expect) ok = 0;
        got += n;
        seq++;
    }
    ra->checksum_ok = ok;
    free(tmp);
    return NULL;
}

int main(int argc, char **argv) {
    const char *path = (argc >= 2) ? argv[1] : "/tmp/orb_dax_dir/ring.shm";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) { perror("open"); return 1; }
    if (ftruncate(fd, FILE_SIZE) < 0) { perror("ftruncate"); return 1; }

    uint8_t *mem = mmap(NULL, FILE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) { perror("mmap"); return 1; }
    memset(mem, 0, FILE_SIZE);

    shm_hdr_t *hdr = (shm_hdr_t *)mem;
    uint8_t *h2g = mem + HDR_SIZE;
    uint8_t *g2h = mem + HDR_SIZE + RING_CAP;

    fprintf(stderr, "[dax_host] waiting for Linux guest to map DAX ring...\n");
    uint64_t wait_t0 = now_ns();
    while (atomic_load_explicit(&hdr->ready, memory_order_acquire) != 1) {
        if (now_ns() - wait_t0 > 10000000000ULL) {
            fprintf(stderr, "[dax_host] TIMEOUT waiting for guest!\n");
            return 2;
        }
        usleep(1000);
    }
    fprintf(stderr, "[dax_host] guest mapped DAX ring! Running benchmarks...\n");

    uint64_t wpos = 0, cached_r = 0;
    uint64_t rpos = 0, cached_w = 0;

    /* 1) Bulk duplex: 1024 MiB host->guest + 1024 MiB guest->host = 2048 MiB total */
    const size_t BULK = 1024ULL * 1024 * 1024;
    uint8_t *chunk = malloc(256 * 1024);

    reader_arg_t ra = { .hdr = hdr, .g2h = g2h, .total = BULK, .rpos = rpos, .checksum_ok = 0 };
    pthread_t th;
    uint64_t t0 = now_ns();
    pthread_create(&th, NULL, reader_fn, &ra);
    size_t sent = 0;
    uint64_t seq = 0;
    while (sent < BULK) {
        size_t n = BULK - sent;
        if (n > 256 * 1024) n = 256 * 1024;
        uint8_t tag = (uint8_t)(seq & 0xFF);
        chunk[0] = tag;
        chunk[n / 2] = tag;
        ring_write(hdr, h2g, &wpos, &cached_r, chunk, n);
        sent += n;
        seq++;
    }
    pthread_join(th, NULL);
    uint64_t t1 = now_ns();
    rpos = ra.rpos;
    cached_w = atomic_load_explicit(&hdr->g2h_w, memory_order_acquire);

    double sec = (double)(t1 - t0) / 1e9;
    double mibs = ((double)BULK * 2.0 / (1024.0 * 1024.0)) / sec;
    double gbps = (mibs * 1024.0 * 1024.0 * 8.0) / 1e9;
    printf("SHM Ring over virtio-fs DAX (hv_vm_map) | %7.0f MiB/s (%6.2f Gbps) | 2 GiB duplex | integrity=%s\n",
           mibs, gbps, ra.checksum_ok ? "OK" : "FAIL");

    /* 2) 1 KiB RPC latency */
    const int ITERS = 10000;
    uint8_t tx[1024], rx[1024];
    uint64_t *lats = malloc((size_t)ITERS * sizeof(uint64_t));
    int rpc_ok = 1;
    for (int i = 0; i < 500; i++) {
        tx[0] = (uint8_t)i;
        tx[1023] = (uint8_t)(i * 3);
        ring_write(hdr, h2g, &wpos, &cached_r, tx, sizeof(tx));
        ring_read(hdr, g2h, &rpos, &cached_w, rx, sizeof(rx));
    }
    for (int i = 0; i < ITERS; i++) {
        tx[0] = (uint8_t)(i & 0xFF);
        tx[1023] = (uint8_t)((i * 7) & 0xFF);
        uint64_t rt0 = now_ns();
        ring_write(hdr, h2g, &wpos, &cached_r, tx, sizeof(tx));
        ring_read(hdr, g2h, &rpos, &cached_w, rx, sizeof(rx));
        lats[i] = now_ns() - rt0;
        if (rx[0] != tx[0] || rx[1023] != (uint8_t)(tx[1023] ^ 0xAA)) rpc_ok = 0;
    }
    qsort(lats, (size_t)ITERS, sizeof(uint64_t), cmp_u64);
    printf("  1KiB RPC (10k iters, XOR-verified=%s): p50 = %6.2f us | p99 = %6.2f us\n",
           rpc_ok ? "OK" : "FAIL",
           (double)lats[ITERS / 2] / 1000.0,
           (double)lats[(ITERS * 99) / 100] / 1000.0);

    /* 3) 64 B RPC latency */
    for (int i = 0; i < ITERS; i++) {
        tx[0] = (uint8_t)(i & 0xFF);
        tx[63] = (uint8_t)((i * 11) & 0xFF);
        uint64_t rt0 = now_ns();
        ring_write(hdr, h2g, &wpos, &cached_r, tx, 64);
        ring_read(hdr, g2h, &rpos, &cached_w, rx, 64);
        lats[i] = now_ns() - rt0;
        if (rx[0] != tx[0] || rx[63] != (uint8_t)(tx[63] ^ 0xAA)) rpc_ok = 0;
    }
    qsort(lats, (size_t)ITERS, sizeof(uint64_t), cmp_u64);
    printf("   64B RPC (10k iters, XOR-verified=%s): p50 = %6.2f us | p99 = %6.2f us\n",
           rpc_ok ? "OK" : "FAIL",
           (double)lats[ITERS / 2] / 1000.0,
           (double)lats[(ITERS * 99) / 100] / 1000.0);

    atomic_store_explicit(&hdr->ready, 2, memory_order_release);
    free(lats);
    free(chunk);
    munmap(mem, FILE_SIZE);
    close(fd);
    return 0;
}
