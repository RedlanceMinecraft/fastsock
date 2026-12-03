#if defined(__linux__)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "poller.h"

#include <errno.h>
#include <linux/io_uring.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef IORING_SETUP_CQSIZE
#define IORING_SETUP_CQSIZE (1U << 3)
#endif
#ifndef IORING_SETUP_CLAMP
#define IORING_SETUP_CLAMP (1U << 4)
#endif
#ifndef IORING_FEAT_SINGLE_MMAP
#define IORING_FEAT_SINGLE_MMAP (1U << 0)
#endif

#define URING_SQ_ENTRIES       2048U
#define URING_CQ_ENTRIES       8192U
#define URING_TAG_INTERNAL     0xFFFFFFFFFFFFFFFFULL
#define URING_TAG_TIMEOUT_MASK 0xFF00000000000000ULL
#define URING_TAG_TIMEOUT_BASE 0xFE00000000000000ULL

struct ur_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

typedef struct {
    uint8_t want;
    uint8_t armed;
    uint8_t in_dirty;
    uint8_t deleted;     /* set by poller_del so same-fd reuse always re-arms */
    uint32_t armed_gen;  /* generation of currently armed POLL_ADD in kernel */
    uint32_t gen;        /* monotonic generation; bumped on del/re-arm to drop stale CQEs */
} ur_fd_slot_t;

typedef struct {
    int ring_fd;
    bool single_mmap;

    void *sq_ring_ptr;
    size_t sq_ring_sz;
    void *cq_ring_ptr;
    size_t cq_ring_sz;
    struct io_uring_sqe *sqes;
    size_t sqes_sz;

    uint32_t *sq_head;
    uint32_t *sq_tail;
    uint32_t *sq_mask;
    uint32_t *sq_array;
    uint32_t sq_entries;
    uint32_t sq_pending;

    uint32_t *cq_head;
    uint32_t *cq_tail;
    uint32_t *cq_mask;
    struct io_uring_cqe *cqes;

    ur_fd_slot_t *slots;
    size_t slots_cap;

    int *dirty_fds;
    size_t dirty_len;
    size_t dirty_cap;

    uint64_t timeout_gen;
    struct ur_timespec timeout_ts;
} iouring_impl_t;

static inline int sys_io_uring_setup(uint32_t entries, struct io_uring_params *p) {
    return (int)syscall(__NR_io_uring_setup, entries, p);
}

static inline int sys_io_uring_enter(int fd, uint32_t to_submit, uint32_t min_complete,
                                     uint32_t flags) {
    return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

static inline uint32_t load_acquire(const uint32_t *p) {
    return atomic_load_explicit((const _Atomic uint32_t *)p, memory_order_acquire);
}

static inline void store_release(uint32_t *p, uint32_t v) {
    atomic_store_explicit((_Atomic uint32_t *)p, v, memory_order_release);
}

static inline uint64_t make_user_data(int fd, uint32_t gen) {
    /* Top byte is always 0x00..0xFD (never collides with INTERNAL/TIMEOUT tags) */
    uint32_t g24 = gen & 0x00FFFFFFU;
    if (g24 == 0) g24 = 1;
    return ((uint64_t)g24 << 32) | (uint32_t)fd;
}

static inline uint32_t next_gen(uint32_t g) {
    g = (g + 1U) & 0x00FFFFFFU;
    return g ? g : 1U;
}

static inline uint32_t mask_to_poll_events(uint8_t mask) {
    uint32_t ev = 0;
    if (mask & ORB_POLL_READ) ev |= POLLIN | POLLRDHUP;
    if (mask & ORB_POLL_WRITE) ev |= POLLOUT;
    return ev;
}

static int ur_ensure_fd_cap(iouring_impl_t *u, int fd) {
    if (fd < 0) return -1;
    if ((size_t)fd < u->slots_cap) return 0;
    size_t new_cap = u->slots_cap ? u->slots_cap * 2 : 1024;
    while (new_cap <= (size_t)fd) new_cap *= 2;
    ur_fd_slot_t *ns = realloc(u->slots, new_cap * sizeof(ur_fd_slot_t));
    if (!ns) return -1;
    memset(ns + u->slots_cap, 0, (new_cap - u->slots_cap) * sizeof(ur_fd_slot_t));
    u->slots = ns;
    u->slots_cap = new_cap;
    return 0;
}

static int ur_mark_dirty(iouring_impl_t *u, int fd) {
    if (u->slots[fd].in_dirty) return 0;
    if (u->dirty_len == u->dirty_cap) {
        size_t ncap = u->dirty_cap ? u->dirty_cap * 2 : 512;
        int *nd = realloc(u->dirty_fds, ncap * sizeof(int));
        if (!nd) return -1;
        u->dirty_fds = nd;
        u->dirty_cap = ncap;
    }
    u->dirty_fds[u->dirty_len++] = fd;
    u->slots[fd].in_dirty = 1;
    return 0;
}

static int ur_submit_pending(iouring_impl_t *u, uint32_t min_complete, uint32_t flags) {
    if (u->sq_pending > 0) {
        uint32_t tail = *u->sq_tail + u->sq_pending;
        store_release(u->sq_tail, tail);
    }
    uint32_t to_submit = u->sq_pending;
    u->sq_pending = 0;
    if (to_submit == 0 && min_complete == 0 && flags == 0) return 0;

    for (;;) {
        int ret = sys_io_uring_enter(u->ring_fd, to_submit, min_complete, flags);
        if (ret >= 0) return ret;
        if (errno == EINTR) {
            if (min_complete > 0) return 0;
            continue;
        }
        return -1;
    }
}

static struct io_uring_sqe *ur_get_sqe(iouring_impl_t *u) {
    uint32_t head = load_acquire(u->sq_head);
    uint32_t tail = *u->sq_tail + u->sq_pending;
    if (tail - head >= u->sq_entries) {
        if (ur_submit_pending(u, 0, 0) < 0) return NULL;
        head = load_acquire(u->sq_head);
        tail = *u->sq_tail + u->sq_pending;
        if (tail - head >= u->sq_entries) return NULL;
    }
    uint32_t idx = tail & *u->sq_mask;
    u->sq_array[idx] = idx;
    struct io_uring_sqe *sqe = &u->sqes[idx];
    memset(sqe, 0, sizeof(*sqe));
    u->sq_pending++;
    return sqe;
}

static void iouring_impl_destroy(void *vp) {
    iouring_impl_t *u = (iouring_impl_t *)vp;
    if (!u) return;
    if (u->sqes && u->sqes != MAP_FAILED) munmap(u->sqes, u->sqes_sz);
    if (!u->single_mmap && u->cq_ring_ptr && u->cq_ring_ptr != MAP_FAILED) {
        munmap(u->cq_ring_ptr, u->cq_ring_sz);
    }
    if (u->sq_ring_ptr && u->sq_ring_ptr != MAP_FAILED) {
        munmap(u->sq_ring_ptr, u->sq_ring_sz);
    }
    if (u->ring_fd >= 0) close(u->ring_fd);
    free(u->slots);
    free(u->dirty_fds);
    free(u);
}

static void *iouring_impl_create(void) {
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    p.flags = IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP;
    p.cq_entries = URING_CQ_ENTRIES;

    int fd = sys_io_uring_setup(URING_SQ_ENTRIES, &p);
    if (fd < 0 && errno == EINVAL) {
        memset(&p, 0, sizeof(p));
        p.flags = IORING_SETUP_CQSIZE;
        p.cq_entries = URING_CQ_ENTRIES;
        fd = sys_io_uring_setup(URING_SQ_ENTRIES, &p);
    }
    if (fd < 0) return NULL;

    iouring_impl_t *u = calloc(1, sizeof(*u));
    if (!u) {
        close(fd);
        return NULL;
    }
    u->ring_fd = fd;
    u->single_mmap = (p.features & IORING_FEAT_SINGLE_MMAP) != 0;

    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (u->single_mmap && cq_sz > sq_sz) sq_sz = cq_sz;
    u->sq_ring_sz = sq_sz;
    u->cq_ring_sz = cq_sz;

    u->sq_ring_ptr = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                          fd, IORING_OFF_SQ_RING);
    if (u->sq_ring_ptr == MAP_FAILED) {
        iouring_impl_destroy(u);
        return NULL;
    }
    if (u->single_mmap) {
        u->cq_ring_ptr = u->sq_ring_ptr;
    } else {
        u->cq_ring_ptr = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                              fd, IORING_OFF_CQ_RING);
        if (u->cq_ring_ptr == MAP_FAILED) {
            iouring_impl_destroy(u);
            return NULL;
        }
    }

    u->sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
    u->sqes = mmap(NULL, u->sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                   fd, IORING_OFF_SQES);
    if (u->sqes == MAP_FAILED) {
        iouring_impl_destroy(u);
        return NULL;
    }

    uint8_t *sq_base = (uint8_t *)u->sq_ring_ptr;
    uint8_t *cq_base = (uint8_t *)u->cq_ring_ptr;
    u->sq_head = (uint32_t *)(sq_base + p.sq_off.head);
    u->sq_tail = (uint32_t *)(sq_base + p.sq_off.tail);
    u->sq_mask = (uint32_t *)(sq_base + p.sq_off.ring_mask);
    u->sq_array = (uint32_t *)(sq_base + p.sq_off.array);
    u->sq_entries = p.sq_entries;

    u->cq_head = (uint32_t *)(cq_base + p.cq_off.head);
    u->cq_tail = (uint32_t *)(cq_base + p.cq_off.tail);
    u->cq_mask = (uint32_t *)(cq_base + p.cq_off.ring_mask);
    u->cqes = (struct io_uring_cqe *)(cq_base + p.cq_off.cqes);

    return u;
}

static int iouring_impl_set(void *vp, int fd, uint32_t mask) {
    iouring_impl_t *u = (iouring_impl_t *)vp;
    if (ur_ensure_fd_cap(u, fd) < 0) return -1;
    ur_fd_slot_t *s = &u->slots[fd];
    uint8_t want = (uint8_t)(mask & (ORB_POLL_READ | ORB_POLL_WRITE));
    if (!s->deleted && s->want == want && s->armed == want) {
        return 0; /* 0-syscall fast path */
    }
    s->want = want;
    return ur_mark_dirty(u, fd);
}

static void iouring_impl_del(void *vp, int fd) {
    iouring_impl_t *u = (iouring_impl_t *)vp;
    if (!u || fd < 0 || (size_t)fd >= u->slots_cap) return;
    ur_fd_slot_t *s = &u->slots[fd];
    if (s->want == 0 && s->armed == 0 && !s->deleted) return;
    s->want = 0;
    s->deleted = 1;
    s->gen = next_gen(s->gen); /* immediately invalidate any in-flight CQE for this fd */
    (void)ur_mark_dirty(u, fd);
}

/*
 * Flushes all pending poller_set / poller_del changes into batched SQEs.
 * Uses level-triggered single-shot IORING_OP_POLL_ADD (re-armed in batch on
 * completion) so semantics match epoll/kqueue 100% with zero missed edges and
 * zero per-FD syscalls.
 */
static int ur_flush_dirty(iouring_impl_t *u) {
    size_t n = u->dirty_len;
    u->dirty_len = 0;
    for (size_t i = 0; i < n; i++) {
        int fd = u->dirty_fds[i];
        ur_fd_slot_t *s = &u->slots[fd];
        s->in_dirty = 0;

        bool need_cancel = (s->armed != 0) && (s->deleted || s->armed != s->want);
        bool need_arm = (s->want != 0) && (s->deleted || s->armed != s->want);
        s->deleted = 0;

        if (need_cancel) {
            struct io_uring_sqe *rm = ur_get_sqe(u);
            if (!rm) return -1;
            rm->opcode = IORING_OP_POLL_REMOVE;
            rm->addr = make_user_data(fd, s->armed_gen);
            rm->user_data = URING_TAG_INTERNAL;
            s->armed = 0;
            s->armed_gen = 0;
        }
        if (need_arm) {
            s->gen = next_gen(s->gen);
            struct io_uring_sqe *add = ur_get_sqe(u);
            if (!add) return -1;
            add->opcode = IORING_OP_POLL_ADD;
            add->fd = fd;
            add->poll32_events = mask_to_poll_events(s->want);
            add->user_data = make_user_data(fd, s->gen);
            s->armed = s->want;
            s->armed_gen = s->gen;
        }
    }
    return 0;
}

static int ur_drain_cqes(iouring_impl_t *u, poll_event_t *events, int max_events,
                         uint64_t expected_timeout_tag, bool *saw_timeout) {
    uint32_t head = *u->cq_head;
    uint32_t tail = load_acquire(u->cq_tail);
    int out_n = 0;

    while (head != tail && out_n < max_events) {
        struct io_uring_cqe *cqe = &u->cqes[head & *u->cq_mask];
        uint64_t ud = cqe->user_data;
        int32_t res = cqe->res;
        head++;

        if (ud == URING_TAG_INTERNAL) continue;
        if ((ud & URING_TAG_TIMEOUT_MASK) == URING_TAG_TIMEOUT_BASE) {
            if (saw_timeout && ud == expected_timeout_tag && res == -ETIME) {
                *saw_timeout = true;
            }
            continue;
        }

        int fd = (int)(uint32_t)(ud & 0xFFFFFFFFULL);
        uint32_t gen = (uint32_t)(ud >> 32);
        if (fd < 0 || (size_t)fd >= u->slots_cap) continue;
        ur_fd_slot_t *s = &u->slots[fd];
        if (s->gen != gen || s->deleted) continue; /* stale completion */

        /* Single-shot POLL_ADD completed; re-arm automatically on next wait if still wanted */
        if (s->armed_gen == gen) {
            s->armed = 0;
            s->armed_gen = 0;
            if (s->want != 0) (void)ur_mark_dirty(u, fd);
        }

        if (res < 0) {
            if (res == -ECANCELED || res == -EBADF) continue;
            uint32_t ev = ORB_POLL_ERR | ORB_POLL_READ;
            if (out_n > 0 && events[out_n - 1].fd == fd) {
                events[out_n - 1].events |= ev;
            } else {
                events[out_n].fd = fd;
                events[out_n].events = ev;
                out_n++;
            }
            continue;
        }

        uint32_t pev = (uint32_t)res;
        uint32_t ev = ORB_POLL_NONE;
        if (pev & (POLLIN | POLLRDHUP | POLLHUP)) ev |= ORB_POLL_READ;
        if (pev & POLLOUT) ev |= ORB_POLL_WRITE;
        if (pev & (POLLRDHUP | POLLHUP)) ev |= ORB_POLL_EOF;
        if (pev & (POLLERR | POLLNVAL)) ev |= ORB_POLL_ERR;
        if (ev == ORB_POLL_NONE) continue;

        if (out_n > 0 && events[out_n - 1].fd == fd) {
            events[out_n - 1].events |= ev;
        } else {
            events[out_n].fd = fd;
            events[out_n].events = ev;
            out_n++;
        }
    }

    store_release(u->cq_head, head);
    return out_n;
}

static int iouring_impl_wait(void *vp, poll_event_t *events, int max_events, int timeout_ms) {
    iouring_impl_t *u = (iouring_impl_t *)vp;
    if (ur_flush_dirty(u) < 0) return -1;

    /* Fast path: drain already-ready CQEs without blocking */
    int n = ur_drain_cqes(u, events, max_events, 0, NULL);
    if (n > 0) {
        if (u->sq_pending > 0) (void)ur_submit_pending(u, 0, 0);
        return n;
    }

    if (timeout_ms == 0) {
        if (u->sq_pending > 0 && ur_submit_pending(u, 0, 0) < 0) return -1;
        return ur_drain_cqes(u, events, max_events, 0, NULL);
    }

    uint64_t timeout_tag = 0;
    if (timeout_ms > 0) {
        u->timeout_gen = (u->timeout_gen + 1ULL) & 0x00FFFFFFFFFFFFFFULL;
        if (u->timeout_gen == 0) u->timeout_gen = 1;
        timeout_tag = URING_TAG_TIMEOUT_BASE | u->timeout_gen;

        u->timeout_ts.tv_sec = timeout_ms / 1000;
        u->timeout_ts.tv_nsec = (int64_t)(timeout_ms % 1000) * 1000000LL;
        struct io_uring_sqe *tsqe = ur_get_sqe(u);
        if (tsqe) {
            tsqe->opcode = IORING_OP_TIMEOUT;
            tsqe->addr = (uint64_t)(uintptr_t)&u->timeout_ts;
            tsqe->len = 1;
            tsqe->off = 0; /* fire only on timer expiration (-ETIME) */
            tsqe->user_data = timeout_tag;
        }
    }

    for (;;) {
        if (ur_submit_pending(u, 1, IORING_ENTER_GETEVENTS) < 0) {
            if (errno == EINTR) return 0;
            return -1;
        }
        bool saw_timeout = false;
        n = ur_drain_cqes(u, events, max_events, timeout_tag, &saw_timeout);
        if (n > 0) {
            if (timeout_tag != 0 && !saw_timeout) {
                struct io_uring_sqe *rm = ur_get_sqe(u);
                if (rm) {
                    rm->opcode = IORING_OP_TIMEOUT_REMOVE;
                    rm->addr = timeout_tag;
                    rm->user_data = URING_TAG_INTERNAL;
                }
            }
            return n;
        }
        if (saw_timeout) return 0;
        if (u->dirty_len > 0 && ur_flush_dirty(u) < 0) return -1;
    }
}

const poller_ops_t g_poller_iouring_ops = {
    .name = "io_uring",
    .create = iouring_impl_create,
    .destroy = iouring_impl_destroy,
    .set = iouring_impl_set,
    .del = iouring_impl_del,
    .wait = iouring_impl_wait,
};

#endif
