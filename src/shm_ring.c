#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "shm_ring.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif

static size_t align_ctrl_sz(void) {
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    size_t sz = ORB_SHM_CTRL_SZ;
    return (sz >= ps) ? sz : ps;
}

/*
 * Maps `cap` bytes from `fd` at `offset` TWICE adjacently in virtual memory (`2 * cap` bytes),
 * so any ring wrap-around reads/writes seamlessly as one flat contiguous buffer!
 */
static uint8_t *map_double_ring(int fd, off_t offset, size_t cap) {
#if defined(__APPLE__)
    /* Reserve 2 * cap virtual address space */
    mach_vm_address_t base = 0;
    kern_return_t kr = mach_vm_allocate(mach_task_self(), &base, (mach_vm_size_t)(cap * 2), VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) return NULL;

    /* Map first half from fd */
    void *first = mmap((void *)base, cap, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, offset);
    if (first == MAP_FAILED) {
        mach_vm_deallocate(mach_task_self(), base, (mach_vm_size_t)(cap * 2));
        return NULL;
    }

    /* Map second half from the exact same fd + offset right after first half */
    void *second = mmap((void *)(base + cap), cap, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, offset);
    if (second == MAP_FAILED) {
        munmap(first, cap);
        mach_vm_deallocate(mach_task_self(), base, (mach_vm_size_t)(cap * 2));
        return NULL;
    }
    return (uint8_t *)first;
#else
    /* Linux: reserve 2 * cap anon region, then overlay both halves with MAP_SHARED | MAP_FIXED */
    void *base = mmap(NULL, cap * 2, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return NULL;

    void *first = mmap(base, cap, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, offset);
    if (first == MAP_FAILED) {
        munmap(base, cap * 2);
        return NULL;
    }
    void *second = mmap((uint8_t *)base + cap, cap, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, offset);
    if (second == MAP_FAILED) {
        munmap(base, cap * 2);
        return NULL;
    }
    return (uint8_t *)base;
#endif
}

static void unmap_double_ring(uint8_t *ring, size_t cap) {
    if (!ring) return;
#if defined(__APPLE__)
    mach_vm_deallocate(mach_task_self(), (mach_vm_address_t)ring, (mach_vm_size_t)(cap * 2));
#else
    munmap(ring, cap * 2);
#endif
}

static void bind_side_ptrs(orb_shm_chan_t *ch, orb_shm_ctrl_t *ctrl,
                           uint8_t *ring_a2b, uint8_t *ring_b2a, bool is_side_a) {
    if (is_side_a) {
        ch->tx_ring = ring_a2b;
        ch->rx_ring = ring_b2a;
        ch->tx_w = &ctrl->a2b_write;
        ch->tx_r = &ctrl->a2b_read;
        ch->tx_peer_sleeping = &ctrl->a2b_sleeping;
        ch->tx_self_waiting = &ctrl->a2b_tx_waiting;
        ch->tx_eof = &ctrl->a2b_eof;
        ch->rx_w = &ctrl->b2a_write;
        ch->rx_r = &ctrl->b2a_read;
        ch->rx_self_sleeping = &ctrl->b2a_sleeping;
        ch->rx_peer_waiting = &ctrl->b2a_tx_waiting;
        ch->rx_eof = &ctrl->b2a_eof;
    } else {
        ch->tx_ring = ring_b2a;
        ch->rx_ring = ring_a2b;
        ch->tx_w = &ctrl->b2a_write;
        ch->tx_r = &ctrl->b2a_read;
        ch->tx_peer_sleeping = &ctrl->b2a_sleeping;
        ch->tx_self_waiting = &ctrl->b2a_tx_waiting;
        ch->tx_eof = &ctrl->b2a_eof;
        ch->rx_w = &ctrl->a2b_write;
        ch->rx_r = &ctrl->a2b_read;
        ch->rx_self_sleeping = &ctrl->a2b_sleeping;
        ch->rx_peer_waiting = &ctrl->a2b_tx_waiting;
        ch->rx_eof = &ctrl->a2b_eof;
    }

    ch->cached_tx_w = atomic_load_explicit(ch->tx_w, memory_order_acquire);
    ch->cached_tx_r = atomic_load_explicit(ch->tx_r, memory_order_acquire);
    ch->cached_rx_w = atomic_load_explicit(ch->rx_w, memory_order_acquire);
    ch->cached_rx_r = atomic_load_explicit(ch->rx_r, memory_order_acquire);
}

static int setup_mappings(orb_shm_chan_t *ch, int fd, bool is_side_a) {
    size_t ctrl_sz = align_ctrl_sz();
    orb_shm_ctrl_t *ctrl = mmap(NULL, ctrl_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ctrl == MAP_FAILED) return -1;

    if (ctrl->magic != ORB_SHM_MAGIC || ctrl->capacity == 0 ||
        (ctrl->capacity & (ctrl->capacity - 1)) != 0) {
        munmap(ctrl, ctrl_sz);
        errno = EINVAL;
        return -1;
    }

    uint32_t cap = ctrl->capacity;
    size_t data_off = ctrl->data_offset ? (size_t)ctrl->data_offset : ctrl_sz;
    uint8_t *ring_a2b = map_double_ring(fd, (off_t)data_off, cap);
    if (!ring_a2b) {
        munmap(ctrl, ctrl_sz);
        return -1;
    }
    uint8_t *ring_b2a = map_double_ring(fd, (off_t)(data_off + cap), cap);
    if (!ring_b2a) {
        unmap_double_ring(ring_a2b, cap);
        munmap(ctrl, ctrl_sz);
        return -1;
    }

    ch->shm_fd = fd;
    ch->linear_mode = false;
    ch->ctrl_map_sz = ctrl_sz;
    ch->total_map_sz = 0;
    ch->cap = cap;
    ch->mask = cap - 1;
    ch->ctrl = ctrl;

    bind_side_ptrs(ch, ctrl, ring_a2b, ring_b2a, is_side_a);
    return 0;
}

/* Single flat MAP_SHARED mapping for virtio-fs DAX (one FUSE_SETUPMAPPING -> one hv_vm_map) */
static int setup_linear_mapping(orb_shm_chan_t *ch, int fd, bool is_side_a) {
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < (off_t)ORB_SHM_CTRL_SZ) {
        errno = EINVAL;
        return -1;
    }
    size_t total = (size_t)st.st_size;
    uint8_t *base = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (base == MAP_FAILED) return -1;

    orb_shm_ctrl_t *ctrl = (orb_shm_ctrl_t *)base;
    uint32_t cap = ctrl->capacity;
    size_t data_off = ctrl->data_offset ? (size_t)ctrl->data_offset : ORB_SHM_CTRL_SZ;
    if (ctrl->magic != ORB_SHM_MAGIC || cap == 0 || (cap & (cap - 1)) != 0 ||
        data_off + (size_t)cap * 2 > total) {
        munmap(base, total);
        errno = EINVAL;
        return -1;
    }

    ch->shm_fd = fd;
    ch->linear_mode = true;
    ch->ctrl_map_sz = data_off;
    ch->total_map_sz = total;
    ch->cap = cap;
    ch->mask = cap - 1;
    ch->ctrl = ctrl;

    bind_side_ptrs(ch, ctrl, base + data_off, base + data_off + cap, is_side_a);
    return 0;
}

static int init_backing_fd(int fd, uint32_t ring_cap, bool round_2m) {
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    if (ring_cap == 0) ring_cap = ORB_SHM_DEFAULT_SZ;
    if (ring_cap < ps || (ring_cap & (ring_cap - 1)) != 0) {
        errno = EINVAL;
        return -1;
    }
    size_t ctrl_sz = align_ctrl_sz();
    size_t total = ctrl_sz + (size_t)ring_cap * 2;
    if (round_2m) {
        const size_t align2m = 2U * 1024U * 1024U;
        total = (total + align2m - 1) & ~(align2m - 1);
    }
    if (ftruncate(fd, (off_t)total) < 0) return -1;

    orb_shm_ctrl_t *ctrl = mmap(NULL, ctrl_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ctrl == MAP_FAILED) return -1;
    memset(ctrl, 0, sizeof(*ctrl));
    ctrl->capacity = ring_cap;
    ctrl->mask = ring_cap - 1;
    ctrl->data_offset = (uint32_t)ctrl_sz;
    ctrl->flags = 0;
    atomic_init(&ctrl->a2b_write, 0);
    atomic_init(&ctrl->a2b_read, 0);
    atomic_init(&ctrl->a2b_sleeping, 0);
    atomic_init(&ctrl->a2b_tx_waiting, 0);
    atomic_init(&ctrl->a2b_eof, 0);
    atomic_init(&ctrl->b2a_write, 0);
    atomic_init(&ctrl->b2a_read, 0);
    atomic_init(&ctrl->b2a_sleeping, 0);
    atomic_init(&ctrl->b2a_tx_waiting, 0);
    atomic_init(&ctrl->b2a_eof, 0);
    atomic_init(&ctrl->closed, 0);
    atomic_thread_fence(memory_order_release);
    ctrl->magic = ORB_SHM_MAGIC;
    munmap(ctrl, ctrl_sz);
    return 0;
}

int orb_shm_create(orb_shm_chan_t *ch, uint32_t ring_cap) {
    memset(ch, 0, sizeof(*ch));
    ch->shm_fd = -1;

    int fd = -1;
#if defined(__linux__)
    fd = memfd_create("orb_shm_ring", MFD_CLOEXEC);
#elif defined(__APPLE__)
    /* Pure anonymous XNU POSIX shared RAM (zero APFS vnode/UBC disk-cache overhead!) */
    static _Atomic uint32_t g_shm_seq = 0;
    char name[32];
    for (int tries = 0; tries < 16 && fd < 0; tries++) {
        uint32_t seq = atomic_fetch_add(&g_shm_seq, 1);
        snprintf(name, sizeof(name), "/orbs_%u_%u", (unsigned)getpid(), (unsigned)seq);
        fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) {
            (void)shm_unlink(name);
            break;
        }
    }
#endif
    if (fd < 0) {
        char tmpl[] = "/tmp/orb_shm_XXXXXX";
        fd = mkstemp(tmpl);
        if (fd < 0) return -1;
        (void)unlink(tmpl);
    }

    if (init_backing_fd(fd, ring_cap, false) < 0) {
        close(fd);
        return -1;
    }
    if (setup_mappings(ch, fd, true) < 0) {
        close(fd);
        return -1;
    }
    /* Pre-fault pages so first burst hits hot RAM/L2 without minor page-fault storms */
    memset(ch->tx_ring, 0, ch->cap);
    memset(ch->rx_ring, 0, ch->cap);
    ch->is_owner = true;
    return 0;
}

int orb_shm_attach(orb_shm_chan_t *ch, int shm_fd, bool is_side_a) {
    memset(ch, 0, sizeof(*ch));
    ch->shm_fd = -1;
    if (setup_mappings(ch, shm_fd, is_side_a) < 0) {
        return -1;
    }
    ch->is_owner = false;
    return 0;
}

int orb_shm_open_path(orb_shm_chan_t *ch, const char *path, uint32_t ring_cap, bool create) {
    memset(ch, 0, sizeof(*ch));
    ch->shm_fd = -1;

    int flags = O_RDWR | (create ? (O_CREAT | O_TRUNC) : 0);
    int fd = open(path, flags, 0666);
    if (fd < 0) return -1;

    if (create) {
        if (init_backing_fd(fd, ring_cap, false) < 0) {
            close(fd);
            return -1;
        }
    }
    if (setup_mappings(ch, fd, create) < 0) {
        close(fd);
        return -1;
    }
    ch->is_owner = create;
    return 0;
}

int orb_shm_open_dax(orb_shm_chan_t *ch, const char *path, uint32_t ring_cap, bool create) {
    memset(ch, 0, sizeof(*ch));
    ch->shm_fd = -1;

    int flags = O_RDWR | (create ? (O_CREAT | O_TRUNC) : 0);
    int fd = open(path, flags, 0666);
    if (fd < 0) return -1;

    if (create) {
        if (init_backing_fd(fd, ring_cap, true) < 0) {
            close(fd);
            return -1;
        }
    }
    if (setup_linear_mapping(ch, fd, create) < 0) {
        close(fd);
        return -1;
    }
    /* Pre-fault entire DAX file so APFS allocates all extents and hv_vm_map never hits a hole */
    if (create) {
        if (ch->total_map_sz > ch->ctrl_map_sz) {
            memset((uint8_t *)ch->ctrl + ch->ctrl_map_sz, 0, ch->total_map_sz - ch->ctrl_map_sz);
        }
    } else {
        volatile uint8_t sink = 0;
        const uint8_t *p = (const uint8_t *)ch->ctrl;
        for (size_t off = 0; off < ch->total_map_sz; off += 4096) {
            sink ^= p[off];
        }
        (void)sink;
    }
    ch->is_owner = create;
    return 0;
}

void orb_shm_close(orb_shm_chan_t *ch) {
    if (!ch) return;
    if (ch->ctrl) {
        atomic_store_explicit(&ch->ctrl->closed, 1, memory_order_release);
    }
    if (ch->linear_mode) {
        if (ch->ctrl && ch->total_map_sz > 0) {
            munmap(ch->ctrl, ch->total_map_sz);
        }
    } else {
        if (ch->tx_ring) unmap_double_ring(ch->tx_ring, ch->cap);
        if (ch->rx_ring) unmap_double_ring(ch->rx_ring, ch->cap);
        if (ch->ctrl) munmap(ch->ctrl, ch->ctrl_map_sz);
    }
    if (ch->shm_fd >= 0) close(ch->shm_fd);
    memset(ch, 0, sizeof(*ch));
    ch->shm_fd = -1;
}
