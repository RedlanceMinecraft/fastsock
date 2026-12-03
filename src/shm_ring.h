#ifndef ORB_SHM_RING_H
#define ORB_SHM_RING_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * orb_shm_ring — True Zero-Copy Lock-Free Double-Mapped SPSC Ring Buffer
 *
 * Designed for Apple Silicon (128-byte L1/L2 cache lines) and Linux containers
 * (shared memfd / tmpfs inside OrbStack's single Linux kernel):
 *
 *  - Double-mapped virtual memory ring (mach_vm_remap on macOS, adjacent mmap on Linux):
 *    Every slice up to `capacity` is 100% contiguous in virtual address space (zero wrap-around
 *    copies, zero split iovecs, zero memmove!).
 *  - 128-byte cache-line separated producer/consumer atomics (zero false sharing on M1-M4 Pro).
 *  - Shadow cached head/tail indices (avoids cross-core cache-line bouncing on hot path).
 *  - True in-place zero-copy API: acquire_write() -> fill in place -> commit_write()
 *                                 acquire_read()  -> consume in place -> commit_read()
 *  - Hybrid adaptive spin (ARM64 yield) + OS wakeup pipe/eventfd when peer is sleeping.
 */

#define ORB_CACHELINE      128
#define ORB_SHM_MAGIC      0x4F524253484D3032ULL /* "ORBSHM02" */
#define ORB_SHM_CTRL_SZ    65536U                /* 64 KiB: aligned for 4K/16K/64K pages across macOS & Linux */
#define ORB_SHM_DEFAULT_SZ (1U * 1024U * 1024U)  /* 1 MiB per direction (2 MiB duplex — L2 cache resident!) */

typedef struct {
    _Alignas(ORB_CACHELINE) uint64_t magic;
    uint32_t capacity;       /* power of 2, multiple of page size */
    uint32_t mask;           /* capacity - 1 */
    uint32_t data_offset;    /* byte offset of ring a2b from start of file (ORB_SHM_CTRL_SZ) */
    uint32_t flags;          /* reserved */

    /* Ring A -> B (Server writes, Client reads) */
    _Alignas(ORB_CACHELINE) _Atomic uint64_t a2b_write;
    _Alignas(ORB_CACHELINE) _Atomic uint64_t a2b_read;
    _Alignas(ORB_CACHELINE) _Atomic uint32_t a2b_sleeping;
    _Atomic uint32_t a2b_tx_waiting;
    _Atomic uint32_t a2b_eof;

    /* Ring B -> A (Client writes, Server reads) */
    _Alignas(ORB_CACHELINE) _Atomic uint64_t b2a_write;
    _Alignas(ORB_CACHELINE) _Atomic uint64_t b2a_read;
    _Alignas(ORB_CACHELINE) _Atomic uint32_t b2a_sleeping;
    _Atomic uint32_t b2a_tx_waiting;
    _Atomic uint32_t b2a_eof;

    /* Peer lifecycle */
    _Alignas(ORB_CACHELINE) _Atomic uint32_t closed;
    uint8_t _pad[ORB_CACHELINE - sizeof(uint32_t)];
} orb_shm_ctrl_t;

typedef struct {
    int shm_fd;
    bool is_owner;
    bool linear_mode;       /* true = single flat mmap (virtio-fs DAX / hv_vm_map); false = double-mapped */
    size_t ctrl_map_sz;
    size_t total_map_sz;    /* non-zero in linear_mode */
    uint32_t cap;
    uint32_t mask;

    orb_shm_ctrl_t *ctrl;

    /* Ring buffers (2 * cap bytes each in double-mapped mode; cap bytes each in linear_mode) */
    uint8_t *tx_ring;
    uint8_t *rx_ring;

    /* Pointers into ctrl for this side's tx/rx direction */
    _Atomic uint64_t *tx_w;
    _Atomic uint64_t *tx_r;
    _Atomic uint32_t *tx_peer_sleeping;
    _Atomic uint32_t *tx_self_waiting;
    _Atomic uint32_t *tx_eof;

    _Atomic uint64_t *rx_w;
    _Atomic uint64_t *rx_r;
    _Atomic uint32_t *rx_self_sleeping;
    _Atomic uint32_t *rx_peer_waiting;
    _Atomic uint32_t *rx_eof;

    /* Local cached shadow indices (eliminate cross-core cache bouncing) */
    uint64_t cached_tx_w;
    uint64_t cached_tx_r;
    uint64_t cached_rx_w;
    uint64_t cached_rx_r;
} orb_shm_chan_t;

static inline void orb_cpu_relax(void) {
#if defined(__aarch64__)
    __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__)
    __asm__ __volatile__("pause" ::: "memory");
#endif
}

/* Create a new double-mapped shared-memory channel (backed by anonymous/memfd/tmp fd) */
int orb_shm_create(orb_shm_chan_t *ch, uint32_t ring_cap);

/* Attach peer side to an existing shm_fd (received via SCM_RIGHTS or opened path) */
int orb_shm_attach(orb_shm_chan_t *ch, int shm_fd, bool is_side_a);

/* Create/open named path-backed SHM channel (for --mux-listen shm://path / --mux-connect shm://path) */
int orb_shm_open_path(orb_shm_chan_t *ch, const char *path, uint32_t ring_cap, bool create);

/* Create/open cross-VM virtio-fs DAX SHM channel (single flat MAP_SHARED -> single hv_vm_map!) */
int orb_shm_open_dax(orb_shm_chan_t *ch, const char *path, uint32_t ring_cap, bool create);

void orb_shm_close(orb_shm_chan_t *ch);

/* ---------- True In-Place Zero-Copy Operations (0 syscalls, 0 memcpy!) ---------- */

static inline uint8_t *orb_shm_write_acquire(orb_shm_chan_t *ch, size_t *avail_out) {
    uint64_t w = ch->cached_tx_w;
    uint64_t used = w - ch->cached_tx_r;
    size_t avail = ch->cap - (size_t)used;
    /* Refresh cached consumer index whenever apparent space drops below half a ring */
    if (avail < (ch->cap >> 1)) {
        ch->cached_tx_r = atomic_load_explicit(ch->tx_r, memory_order_acquire);
        used = w - ch->cached_tx_r;
        avail = ch->cap - (size_t)used;
    }
    if (avail == 0) {
        *avail_out = 0;
        return NULL;
    }
    size_t off = (size_t)(w & ch->mask);
    if (ch->linear_mode) {
        size_t tail = ch->cap - off;
        if (avail > tail) avail = tail;
    }
    *avail_out = avail;
    return ch->tx_ring + off;
}

static inline void orb_shm_write_commit(orb_shm_chan_t *ch, size_t n) {
    ch->cached_tx_w += n;
    atomic_store_explicit(ch->tx_w, ch->cached_tx_w, memory_order_release);
}

static inline const uint8_t *orb_shm_read_acquire(orb_shm_chan_t *ch, size_t *avail_out) {
    uint64_t r = ch->cached_rx_r;
    uint64_t avail = ch->cached_rx_w - r;
    /* Refresh cached producer index whenever apparent data drops below half a ring */
    if (avail < (ch->cap >> 1)) {
        ch->cached_rx_w = atomic_load_explicit(ch->rx_w, memory_order_acquire);
        avail = ch->cached_rx_w - r;
    }
    if (avail == 0) {
        *avail_out = 0;
        return NULL;
    }
    size_t off = (size_t)(r & ch->mask);
    size_t n = (size_t)avail;
    if (ch->linear_mode) {
        size_t tail = ch->cap - off;
        if (n > tail) n = tail;
    }
    *avail_out = n;
    return ch->rx_ring + off;
}

static inline void orb_shm_read_commit(orb_shm_chan_t *ch, size_t n) {
    ch->cached_rx_r += n;
    atomic_store_explicit(ch->rx_r, ch->cached_rx_r, memory_order_release);
}

#endif /* ORB_SHM_RING_H */
