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

#ifndef IORING_POLL_ADD_MULTI
#define IORING_POLL_ADD_MULTI (1U << 0)
#endif
#ifndef IORING_CQE_F_MORE
#define IORING_CQE_F_MORE (1U << 1)
#endif
#ifndef IORING_SETUP_CQSIZE
#define IORING_SETUP_CQSIZE (1U << 3)
#endif
#ifndef IORING_SETUP_CLAMP
#define IORING_SETUP_CLAMP (1U << 4)
#endif
#ifndef IORING_FEAT_SINGLE_MMAP
#define IORING_FEAT_SINGLE_MMAP (1U << 0)
#endif

#define URING_SQ_ENTRIES      2048U
#define URING_CQ_ENTRIES      8192U
#define URING_TAG_INTERNAL    0xFFFFFFFFFFFFFFFFULL
#define URING_TAG_TIMEOUT     0xFFFFFFFFFFFFFFFEULL

struct ur_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

typedef struct {
    uint8_t want;
    uint8_t armed;
    uint8_t in_dirty;
    uint8_t pad;
    uint32_t gen;
} ur_fd_slot_t;

typedef struct {
    int ring_fd;
    bool single_mmap;
    bool use_multishot;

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
    return ((uint64_t)gen << 32) | (uint32_t)fd;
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
        /* Flush current SQ batch to kernel before acquiring another SQE */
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

static bool ur_probe_multishot(iouring_impl_t *u) {
    int pfd[2];
    if (pipe(pfd) < 0) return false;
    uint8_t b = 1;
    if (write(pfd[1], &b, 1) != 1) {
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }

    struct io_uring_sqe *sqe = ur_get_sqe(u);
    if (!sqe) {
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = pfd[0];
    sqe->len = IORING_POLL_ADD_MULTI;
    sqe->poll32_events = POLLIN;
    sqe->user_data = URING_TAG_INTERNAL;

    bool supported = false;
    if (ur_submit_pending(u, 1, IORING_ENTER_GETEVENTS) >= 0) {
        uint32_t head = *u->cq_head;
        uint32_t tail = load_acquire(u->cq_tail);
        while (head != tail) {
            struct io_uring_cqe *cqe = &u->cqes[head & *u->cq_mask];
            if (cqe->user_data == URING_TAG_INTERNAL && cqe->res >= 0) {
                supported = true;
            }
            head++;
        }
        store_release(u->cq_head, head);

        if (supported) {
            /* Cancel probe poll cleanly before closing pipe */
            struct io_uring_sqe *rm = ur_get_sqe(u);
            if (rm) {
                rm->opcode = IORING_OP_POLL_REMOVE;
                rm->addr = URING_TAG_INTERNAL;
                rm->user_data = URING_TAG_INTERNAL;
                (void)ur_submit_pending(u, 1, IORING_ENTER_GETEVENTS);
                head = *u->cq_head;
                tail = load_acquire(u->cq_tail);
                store_release(u->cq_head, tail);
            }
        }
    }

    close(pfd[0]);
    close(pfd[1]);
    return supported;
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
        /* Fallback for kernels without IORING_SETUP_CLAMP */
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

    u->use_multishot = ur_probe_multishot(u);
    return u;
}

static int iouring_impl_set(void *vp, int fd, uint32_t mask) {
    iouring_impl_t *u = (iouring_impl_t *)vp;
    if (ur_ensure_fd_cap(u, fd) < 0) return -1;
    uint8_t want = (uint8_t)(mask & (ORB_POLL_READ | ORB_POLL_WRITE));
    if (u->slots[fd].want == want && u->slots[fd].armed == want) {
        return 0; /* 0-syscall fast path */
    }
    u->slots[fd].want = want;
    return ur_mark_dirty(u, fd);
}

static void iouring_impl_del(void *vp, int fd) {
    iouring_impl_t *u = (iouring_impl_t *)vp;
    if (!u || fd < 0 || (size_t)fd >= u->slots_cap) return;
    if (u->slots[fd].want == 0 && u->slots[fd].armed == 0) return;
    u->slots[fd].want = 0;
    (void)ur_mark_dirty(u, fd);
}

static int ur_flush_dirty(iouring_impl_t *u) {
    size_t n = u->dirty_len;
    u->dirty_len = 0;
    for (size_t i = 0; i < n; i++) {
        int fd = u->dirty_fds[i];
        ur_fd_slot_t *s = &u->slots[fd];
        s->in_dirty = 0;
        if (s->armed == s->want) continue;

        if (s->armed != 0) {
            struct io_uring_sqe *rm = ur_get_sqe(u);
            if (!rm) return -1;
            rm->opcode = IORING_OP_POLL_REMOVE;
            rm->addr = make_user_data(fd, s->gen);
            rm->user_data = URING_TAG_INTERNAL;
            s->armed = 0;
        }
        if (s->want != 0) {
            s->gen++;
            if (s->gen == 0) s->gen = 1;
            struct io_uring_sqe *add = ur_get_sqe(u);
            if (!add) return -1;
            add->opcode = IORING_OP_POLL_ADD;
            add->fd = fd;
            add->len = u->use_multishot ? IORING_POLL_ADD_MULTI : 0;
            add->poll32_events = mask_to_poll_events(s->want);
            add->user_data = make_user_data(fd, s->gen);
            s->armed = s->want;
        }
    }
    return 0;
}

static int ur_drain_cqes(iouring_impl_t *u, poll_event_t *events, int max_events, bool *saw_timeout) {
    uint32_t head = *u->cq_head;
    uint32_t tail = load_acquire(u->cq_tail);
    int out_n = 0;

    while (head != tail && out_n < max_events) {
        struct io_uring_cqe *cqe = &u->cqes[head & *u->cq_mask];
        uint64_t ud = cqe->user_data;
        int32_t res = cqe->res;
        uint32_t flags = cqe->flags;
        head++;

        if (ud == URING_TAG_INTERNAL) continue;
        if (ud == URING_TAG_TIMEOUT) {
            if (saw_timeout && res == -ETIME) *saw_timeout = true;
            continue;
        }

        int fd = (int)(uint32_t)(ud & 0xFFFFFFFFULL);
        uint32_t gen = (uint32_t)(ud >> 32);
        if (fd < 0 || (size_t)fd >= u->slots_cap) continue;
        ur_fd_slot_t *s = &u->slots[fd];
        if (s->gen != gen) continue; /* stale completion from modified/closed fd */

        if (!(flags & IORING_CQE_F_MORE)) {
            s->armed = 0;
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
    int n = ur_drain_cqes(u, events, max_events, NULL);
    if (n > 0) {
        if (u->sq_pending > 0) (void)ur_submit_pending(u, 0, 0);
        return n;
    }

    if (timeout_ms == 0) {
        if (u->sq_pending > 0 && ur_submit_pending(u, 0, 0) < 0) return -1;
        return ur_drain_cqes(u, events, max_events, NULL);
    }

    bool armed_timeout = false;
    if (timeout_ms > 0) {
        u->timeout_ts.tv_sec = timeout_ms / 1000;
        u->timeout_ts.tv_nsec = (int64_t)(timeout_ms % 1000) * 1000000LL;
        struct io_uring_sqe *tsqe = ur_get_sqe(u);
        if (tsqe) {
            tsqe->opcode = IORING_OP_TIMEOUT;
            tsqe->addr = (uint64_t)(uintptr_t)&u->timeout_ts;
            tsqe->len = 1;
            tsqe->off = 0; /* fire only on timer expiration (-ETIME) */
            tsqe->user_data = URING_TAG_TIMEOUT;
            armed_timeout = true;
        }
    }

    for (;;) {
        if (ur_submit_pending(u, 1, IORING_ENTER_GETEVENTS) < 0) {
            if (errno == EINTR) return 0;
            return -1;
        }
        bool saw_timeout = false;
        n = ur_drain_cqes(u, events, max_events, &saw_timeout);
        if (n > 0) {
            if (armed_timeout && !saw_timeout) {
                /* Cancel pending timeout so it doesn't leak into next wait */
                struct io_uring_sqe *rm = ur_get_sqe(u);
                if (rm) {
                    rm->opcode = IORING_OP_TIMEOUT_REMOVE;
                    rm->addr = URING_TAG_TIMEOUT;
                    rm->user_data = URING_TAG_INTERNAL;
                }
            }
            return n;
        }
        if (saw_timeout) return 0;
        /* Only internal POLL_REMOVE completions arrived; if dirty re-arms exist, flush & retry */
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
