#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "common.h"
#include "mux.h"
#include "poller.h"
#include "shm_ring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#endif

/* ---------- Slab-pooled page-aligned ring buffers (zero malloc on hot path) ---------- */

static ring_buf_t *ring_acquire(ring_buf_t **pool, size_t *pool_count, size_t cap) {
    ring_buf_t **pp = pool;
    while (*pp) {
        if ((*pp)->cap == cap) {
            ring_buf_t *r = *pp;
            *pp = r->pool_next;
            r->pool_next = NULL;
            if (*pool_count > 0) (*pool_count)--;
            r->head = r->tail = r->len = 0;
            return r;
        }
        pp = &(*pp)->pool_next;
    }
    ring_buf_t *r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    void *mem = NULL;
    if (posix_memalign(&mem, 4096, cap) != 0) {
        free(r);
        return NULL;
    }
    r->data = (uint8_t *)mem;
    r->cap = cap;
    return r;
}

static void ring_release(ring_buf_t **pool, size_t *pool_count, ring_buf_t *r) {
    if (!r) return;
    if (*pool_count >= ORB_RING_POOL_MAX || r->cap > ORB_RING_CAP) {
        free(r->data);
        free(r);
        return;
    }
    r->head = r->tail = r->len = 0;
    r->pool_next = *pool;
    *pool = r;
    (*pool_count)++;
}

static int ring_grow(ring_buf_t *r, size_t needed, size_t max_cap) {
    if (r->cap - r->len >= needed) return 0;
    size_t new_cap = r->cap ? r->cap * 2 : 65536;
    while (new_cap - r->len < needed && new_cap < max_cap) {
        new_cap *= 2;
    }
    if (new_cap > max_cap) new_cap = max_cap;
    if (new_cap - r->len < needed) return -1;
    void *mem = NULL;
    if (posix_memalign(&mem, 4096, new_cap) != 0) return -1;
    uint8_t *nd = (uint8_t *)mem;
    size_t first = r->cap - r->head;
    if (first > r->len) first = r->len;
    if (first > 0) memcpy(nd, r->data + r->head, first);
    if (r->len > first) memcpy(nd + first, r->data, r->len - first);
    free(r->data);
    r->data = nd;
    r->cap = new_cap;
    r->head = 0;
    r->tail = r->len;
    return 0;
}

static void ring_pool_free(ring_buf_t **pool) {
    ring_buf_t *cur = *pool;
    while (cur) {
        ring_buf_t *nxt = cur->pool_next;
        free(cur->data);
        free(cur);
        cur = nxt;
    }
    *pool = NULL;
}

static size_t ring_push(ring_buf_t *r, const uint8_t *src, size_t n) {
    size_t avail = r->cap - r->len;
    if (n > avail) n = avail;
    if (n == 0) return 0;
    size_t first = r->cap - r->tail;
    if (first > n) first = n;
    memcpy(r->data + r->tail, src, first);
    if (n > first) {
        memcpy(r->data, src + first, n - first);
    }
    r->tail = (r->tail + n) % r->cap;
    r->len += n;
    return n;
}

static ssize_t ring_flush_fd(ring_buf_t *r, int fd) {
    if (r->len == 0) return 0;
    struct iovec iov[2];
    int iovcnt = 1;
    size_t first = r->cap - r->head;
    if (first >= r->len) {
        iov[0].iov_base = r->data + r->head;
        iov[0].iov_len = r->len;
    } else {
        iov[0].iov_base = r->data + r->head;
        iov[0].iov_len = first;
        iov[1].iov_base = r->data;
        iov[1].iov_len = r->len - first;
        iovcnt = 2;
    }
    ssize_t w = writev(fd, iov, iovcnt);
    if (w > 0) {
        r->head = (r->head + (size_t)w) % r->cap;
        r->len -= (size_t)w;
    }
    return w;
}

static ssize_t write_nosig(int fd, const void *buf, size_t len) {
#if defined(MSG_NOSIGNAL)
    return send(fd, buf, len, MSG_NOSIGNAL);
#else
    return write(fd, buf, len);
#endif
}

/* ---------- Core Engine Structures ---------- */

typedef enum {
    FD_NONE = 0,
    FD_ROUTE_LISTENER,
    FD_UDP_LISTENER,
    FD_DIRECT_CLIENT,
    FD_DIRECT_UPSTREAM,
    FD_MUX_LISTENER,
    FD_MUX_TUNNEL,
    FD_MUX_STREAM_LOCAL,
    FD_FDPASS_PENDING,
    FD_FDPASS_SENT,
    FD_CTL_LISTENER
} fd_role_t;

typedef struct direct_dir {
#if defined(__linux__)
    int pipe_fd[2];
    size_t pipe_bytes;
    bool use_splice;
#endif
    ring_buf_t *ring;
    bool eof_in;
    bool shut_out;
} direct_dir_t;

typedef struct direct_conn {
    int cfd;
    int ufd;
    int route_idx;
    bool u_connecting;
    direct_dir_t c2u;
    direct_dir_t u2c;
    struct direct_conn *prev, *next;
} direct_conn_t;

typedef struct fdpass_conn {
    int cfd;
    int ufd;
    int route_idx;
} fdpass_conn_t;

typedef struct mux_stream {
    uint32_t id;
    int local_fd;
    int route_idx;
    int export_idx;
    bool local_connecting;
    bool local_eof;
    bool remote_eof;
    bool local_shut_wr;
    bool is_udp;
    bool udp_host_side;
    struct sockaddr_storage udp_peer;
    socklen_t udp_peer_len;
    uint64_t udp_last_ms;
    uint32_t send_win;
    uint32_t recv_unacked;
    ring_buf_t *tx_local;
    struct mux_stream *hash_next;
    struct mux_stream *udp_hash_next;
    struct mux_stream *list_prev, *list_next;
} mux_stream_t;

#define MUX_HASH_BUCKETS 65536
#define UDP_HASH_BUCKETS 4096
#define UDP_IDLE_TIMEOUT_MS 60000ULL

typedef struct {
    bool enabled;
    bool is_server;
    bool use_shm;        /* true when ep.kind == EP_SHM or dax:// */
    bool use_dax;        /* true when dax://<file>@<doorbell_uri> (cross-VM virtio-fs DAX) */
    bool dax_verified;   /* true on Linux when dax_path is confirmed on virtiofs with -o dax */
    bool shm_ready;      /* true once SCM_RIGHTS or DAX ready-byte handshake completes */
    bool shm_tx_paused;  /* true when streams paused waiting for SHM TX space */
    char dax_path[ORB_MAX_URI];
    orb_shm_chan_t shm;

    endpoint_t ep;
    int listen_fd;
    int tunnel_fd;       /* TCP/vsock data fd OR AF_UNIX wakeup doorbell fd in SHM mode */
    bool connecting;
    uint32_t next_stream_id;
    uint64_t next_reconnect_ms;
    uint64_t reconnect_backoff_ms;

    /* Stream-socket (TCP/vsock) buffers */
    uint8_t *rx_buf;
    size_t rx_cap;
    size_t rx_pos;
    size_t rx_len;
    ring_buf_t *tx_ring;
#if defined(__linux__)
    int egress_pipe[2];
    size_t splice_rem;
#endif

    mux_stream_t *buckets[MUX_HASH_BUCKETS];
    mux_stream_t *udp_buckets[UDP_HASH_BUCKETS];
    mux_stream_t *stream_head;
    size_t stream_count;
    uint64_t last_udp_gc_ms;
} mux_state_t;

typedef struct {
    fd_role_t role;
    void *ptr;
    int idx;
} fd_slot_t;

struct proxy_ctx {
    poller_t *poller;
    volatile sig_atomic_t stop_flag;
    volatile sig_atomic_t reload_flag;

    fd_slot_t *fd_map;
    size_t fd_map_cap;

    route_t routes[ORB_MAX_ROUTES];
    size_t route_count;

    export_t exports[ORB_MAX_EXPORTS];
    size_t export_count;

    direct_conn_t *direct_head;
    mux_state_t mux;

    ring_buf_t *ring_pool;
    size_t ring_pool_count;
    uint8_t *scratch_buf;

    char ctl_path[ORB_MAX_URI];
    int ctl_fd;

    proxy_stats_t stats;
};

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int ensure_fd_slot(proxy_ctx_t *ctx, int fd) {
    if (fd < 0) return -1;
    if ((size_t)fd < ctx->fd_map_cap) return 0;
    size_t new_cap = ctx->fd_map_cap ? ctx->fd_map_cap * 2 : 1024;
    while (new_cap <= (size_t)fd) new_cap *= 2;
    fd_slot_t *nm = realloc(ctx->fd_map, new_cap * sizeof(fd_slot_t));
    if (!nm) return -1;
    memset(nm + ctx->fd_map_cap, 0, (new_cap - ctx->fd_map_cap) * sizeof(fd_slot_t));
    ctx->fd_map = nm;
    ctx->fd_map_cap = new_cap;
    return 0;
}

static void fd_register(proxy_ctx_t *ctx, int fd, fd_role_t role, void *ptr, int idx) {
    if (ensure_fd_slot(ctx, fd) < 0) return;
    ctx->fd_map[fd].role = role;
    ctx->fd_map[fd].ptr = ptr;
    ctx->fd_map[fd].idx = idx;
}

static void fd_unregister(proxy_ctx_t *ctx, int fd) {
    if (fd < 0) return;
    poller_del(ctx->poller, fd);
    if ((size_t)fd < ctx->fd_map_cap) {
        ctx->fd_map[fd].role = FD_NONE;
        ctx->fd_map[fd].ptr = NULL;
        ctx->fd_map[fd].idx = -1;
    }
}

/* ---------- Forward declarations ---------- */
static void mux_close_tunnel(proxy_ctx_t *ctx);
static void mux_update_tunnel_poll(proxy_ctx_t *ctx);
static void mux_update_stream_poll(proxy_ctx_t *ctx, mux_stream_t *st);
static void mux_destroy_stream(proxy_ctx_t *ctx, mux_stream_t *st, bool send_rst);
static void mux_dispatch_frame(proxy_ctx_t *ctx, const mux_hdr_t *hdr, const uint8_t *payload);

/* ---------- Mux Helpers ---------- */

static inline bool mux_tunnel_ready(const proxy_ctx_t *ctx) {
    if (ctx->mux.tunnel_fd < 0 || ctx->mux.connecting) return false;
    if (ctx->mux.use_shm) return ctx->mux.shm_ready;
    return true;
}

static inline void shm_maybe_ring_doorbell(proxy_ctx_t *ctx) {
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_load_explicit(ctx->mux.shm.tx_peer_sleeping, memory_order_acquire) != 0) {
        uint8_t b = 1;
        (void)write_nosig(ctx->mux.tunnel_fd, &b, 1);
    }
}

static inline size_t shm_total_tx_avail(orb_shm_chan_t *ch) {
    uint64_t used = ch->cached_tx_w - ch->cached_tx_r;
    size_t avail = ch->cap - (size_t)used;
    if (avail < (ch->cap >> 1)) {
        ch->cached_tx_r = atomic_load_explicit(ch->tx_r, memory_order_acquire);
        used = ch->cached_tx_w - ch->cached_tx_r;
        avail = ch->cap - (size_t)used;
    }
    return avail;
}

static inline size_t shm_total_rx_avail(orb_shm_chan_t *ch) {
    uint64_t avail = ch->cached_rx_w - ch->cached_rx_r;
    if (avail < (ch->cap >> 1)) {
        ch->cached_rx_w = atomic_load_explicit(ch->rx_w, memory_order_acquire);
        avail = ch->cached_rx_w - ch->cached_rx_r;
    }
    return (size_t)avail;
}

static inline void shm_copy_out(const orb_shm_chan_t *ch, uint64_t pos, uint8_t *dst, size_t len) {
    size_t off = (size_t)(pos & ch->mask);
    if (!ch->linear_mode || off + len <= ch->cap) {
        memcpy(dst, ch->rx_ring + off, len);
    } else {
        size_t first = ch->cap - off;
        memcpy(dst, ch->rx_ring + off, first);
        memcpy(dst + first, ch->rx_ring, len - first);
    }
}

static inline void shm_write_bytes(orb_shm_chan_t *ch, uint64_t pos, const uint8_t *src, size_t len) {
    size_t off = (size_t)(pos & ch->mask);
    if (!ch->linear_mode || off + len <= ch->cap) {
        memcpy(ch->tx_ring + off, src, len);
    } else {
        size_t first = ch->cap - off;
        memcpy(ch->tx_ring + off, src, first);
        memcpy(ch->tx_ring, src + first, len - first);
    }
}

static inline bool mux_tx_congested(proxy_ctx_t *ctx) {
    if (ctx->mux.use_shm) {
        return shm_total_tx_avail(&ctx->mux.shm) < (ORB_MUX_MAX_FRAME + ORBMUX_HDR_SIZE);
    }
#if defined(__linux__)
    if (ctx->mux.splice_rem > 0) return true;
#endif
    return ctx->mux.tx_ring && ctx->mux.tx_ring->len >= ORB_MUX_TX_PAUSE_AT;
}

static void mux_pause_or_resume_all_streams(proxy_ctx_t *ctx) {
    for (mux_stream_t *st = ctx->mux.stream_head; st != NULL; st = st->list_next) {
        mux_update_stream_poll(ctx, st);
    }
}

static int mux_send_frame_ex(proxy_ctx_t *ctx, uint8_t type, uint16_t flags, uint32_t stream_id,
                             const void *payload, uint32_t payload_len, uint32_t hdr_len_field) {
    if (!mux_tunnel_ready(ctx)) return -1;
    mux_hdr_t hdr;
    hdr.version = ORBMUX_VERSION;
    hdr.type = type;
    hdr.flags = flags;
    hdr.stream_id = stream_id;
    hdr.length = hdr_len_field;

    size_t total = ORBMUX_HDR_SIZE + payload_len;
    bool udp_best_effort = ((flags & MUX_FLAG_UDP) != 0 && type == MUX_FRAME_DATA);

    /* SHM / DAX fast-path: direct lock-free write into peer shared memory! */
    if (ctx->mux.use_shm) {
        size_t avail = shm_total_tx_avail(&ctx->mux.shm);
        for (int spin = 0; avail < total && spin < (udp_best_effort ? 64 : 400); spin++) {
            shm_maybe_ring_doorbell(ctx);
            orb_cpu_relax();
            avail = shm_total_tx_avail(&ctx->mux.shm);
        }
        if (avail < total) {
            if (udp_best_effort) return -1; /* best-effort UDP drop under saturation */
            log_err("shm ring full for control frame, resetting tunnel");
            mux_close_tunnel(ctx);
            return -1;
        }
        uint64_t pos = ctx->mux.shm.cached_tx_w;
        shm_write_bytes(&ctx->mux.shm, pos, (const uint8_t *)&hdr, ORBMUX_HDR_SIZE);
        if (payload_len > 0) {
            shm_write_bytes(&ctx->mux.shm, pos + ORBMUX_HDR_SIZE, (const uint8_t *)payload, payload_len);
        }
        orb_shm_write_commit(&ctx->mux.shm, total);
        shm_maybe_ring_doorbell(ctx);
        return 0;
    }

    bool queue_only = (ctx->mux.tx_ring->len > 0);
#if defined(__linux__)
    if (ctx->mux.splice_rem > 0) queue_only = true;
#endif

    if (!queue_only) {
        struct iovec iov[2];
        int cnt = 1;
        iov[0].iov_base = &hdr;
        iov[0].iov_len = ORBMUX_HDR_SIZE;
        if (payload_len > 0) {
            iov[1].iov_base = (void *)payload;
            iov[1].iov_len = payload_len;
            cnt = 2;
        }
        ssize_t w = writev(ctx->mux.tunnel_fd, iov, cnt);
        if (w == (ssize_t)total) return 0;
        if (w < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                mux_close_tunnel(ctx);
                return -1;
            }
            w = 0;
        }
        size_t off = (size_t)w;
        size_t rem_push = total - off;
        if (ring_grow(ctx->mux.tx_ring, rem_push, ORB_MUX_TX_MAX_CAP) < 0) {
            log_err("mux tx_ring max cap reached (%zu bytes), resetting tunnel", ctx->mux.tx_ring->cap);
            mux_close_tunnel(ctx);
            return -1;
        }
        if (off < ORBMUX_HDR_SIZE) {
            (void)ring_push(ctx->mux.tx_ring, ((const uint8_t *)&hdr) + off, ORBMUX_HDR_SIZE - off);
            if (payload_len > 0) {
                (void)ring_push(ctx->mux.tx_ring, (const uint8_t *)payload, payload_len);
            }
        } else {
            size_t poff = off - ORBMUX_HDR_SIZE;
            (void)ring_push(ctx->mux.tx_ring, ((const uint8_t *)payload) + poff, payload_len - poff);
        }
        mux_update_tunnel_poll(ctx);
        return 0;
    }

    if (ring_grow(ctx->mux.tx_ring, total, ORB_MUX_TX_MAX_CAP) < 0) {
        log_err("mux tx_ring overflow (%zu/%zu), resetting tunnel",
                ctx->mux.tx_ring->len, ctx->mux.tx_ring->cap);
        mux_close_tunnel(ctx);
        return -1;
    }
    (void)ring_push(ctx->mux.tx_ring, (const uint8_t *)&hdr, ORBMUX_HDR_SIZE);
    if (payload_len > 0) {
        (void)ring_push(ctx->mux.tx_ring, (const uint8_t *)payload, payload_len);
    }
    mux_update_tunnel_poll(ctx);
    return 0;
}

static int mux_send_frame(proxy_ctx_t *ctx, uint8_t type, uint32_t stream_id,
                          const void *payload, uint32_t payload_len, uint32_t hdr_len_field) {
    return mux_send_frame_ex(ctx, type, 0, stream_id, payload, payload_len, hdr_len_field);
}

static uint32_t udp_peer_hash(int route_idx, const struct sockaddr_storage *ss) {
    uint32_t h = (uint32_t)route_idx * 2654435761u;
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        h ^= s4->sin_addr.s_addr;
        h ^= ((uint32_t)s4->sin_port << 16) | (uint32_t)s4->sin_port;
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        uint32_t w[4];
        memcpy(w, &s6->sin6_addr, sizeof(w));
        h ^= w[0] ^ w[1] ^ w[2] ^ w[3] ^ ((uint32_t)s6->sin6_port << 16);
    }
    h ^= h >> 16;
    return h % UDP_HASH_BUCKETS;
}

static bool udp_peer_eq(const struct sockaddr_storage *a, const struct sockaddr_storage *b) {
    if (a->ss_family != b->ss_family) return false;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return x->sin6_port == y->sin6_port &&
               memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr)) == 0;
    }
    return false;
}

static mux_stream_t *udp_peer_find(proxy_ctx_t *ctx, int route_idx, const struct sockaddr_storage *ss) {
    uint32_t b = udp_peer_hash(route_idx, ss);
    for (mux_stream_t *st = ctx->mux.udp_buckets[b]; st != NULL; st = st->udp_hash_next) {
        if (st->route_idx == route_idx && udp_peer_eq(&st->udp_peer, ss)) return st;
    }
    return NULL;
}

static void udp_peer_insert(proxy_ctx_t *ctx, mux_stream_t *st) {
    uint32_t b = udp_peer_hash(st->route_idx, &st->udp_peer);
    st->udp_hash_next = ctx->mux.udp_buckets[b];
    ctx->mux.udp_buckets[b] = st;
}

static void udp_peer_unlink(proxy_ctx_t *ctx, mux_stream_t *st) {
    if (!st->udp_host_side) return;
    /* Scan its bucket (or all buckets if route_idx was cleared by dynamic del) */
    if (st->route_idx >= 0) {
        uint32_t b = udp_peer_hash(st->route_idx, &st->udp_peer);
        mux_stream_t **pp = &ctx->mux.udp_buckets[b];
        while (*pp) {
            if (*pp == st) {
                *pp = st->udp_hash_next;
                st->udp_hash_next = NULL;
                return;
            }
            pp = &(*pp)->udp_hash_next;
        }
    }
    for (uint32_t b = 0; b < UDP_HASH_BUCKETS; b++) {
        mux_stream_t **pp = &ctx->mux.udp_buckets[b];
        while (*pp) {
            if (*pp == st) {
                *pp = st->udp_hash_next;
                st->udp_hash_next = NULL;
                return;
            }
            pp = &(*pp)->udp_hash_next;
        }
    }
}

static mux_stream_t *mux_find_stream(proxy_ctx_t *ctx, uint32_t id) {
    mux_stream_t *st = ctx->mux.buckets[id % MUX_HASH_BUCKETS];
    while (st) {
        if (st->id == id) return st;
        st = st->hash_next;
    }
    return NULL;
}

static void mux_insert_stream(proxy_ctx_t *ctx, mux_stream_t *st) {
    uint32_t b = st->id % MUX_HASH_BUCKETS;
    st->hash_next = ctx->mux.buckets[b];
    ctx->mux.buckets[b] = st;

    st->list_prev = NULL;
    st->list_next = ctx->mux.stream_head;
    if (ctx->mux.stream_head) ctx->mux.stream_head->list_prev = st;
    ctx->mux.stream_head = st;
    ctx->mux.stream_count++;
    ctx->stats.total_mux_streams++;
    ctx->stats.active_mux_streams++;
}

static void mux_unlink_stream(proxy_ctx_t *ctx, mux_stream_t *st) {
    udp_peer_unlink(ctx, st);
    uint32_t b = st->id % MUX_HASH_BUCKETS;
    mux_stream_t **pp = &ctx->mux.buckets[b];
    while (*pp) {
        if (*pp == st) {
            *pp = st->hash_next;
            break;
        }
        pp = &(*pp)->hash_next;
    }
    if (st->list_prev) st->list_prev->list_next = st->list_next;
    else ctx->mux.stream_head = st->list_next;
    if (st->list_next) st->list_next->list_prev = st->list_prev;
    ctx->mux.stream_count--;
    if (ctx->stats.active_mux_streams > 0) ctx->stats.active_mux_streams--;
}

static void mux_destroy_stream(proxy_ctx_t *ctx, mux_stream_t *st, bool send_rst) {
    if (!st) return;
    if (send_rst && mux_tunnel_ready(ctx)) {
        (void)mux_send_frame(ctx, MUX_FRAME_RST, st->id, NULL, 0, 0);
    }
    if (st->local_fd >= 0) {
        fd_unregister(ctx, st->local_fd);
        close(st->local_fd);
        st->local_fd = -1;
    }
    if (st->route_idx >= 0 && (size_t)st->route_idx < ctx->route_count &&
        ctx->routes[st->route_idx].active_conns > 0) {
        ctx->routes[st->route_idx].active_conns--;
    }
    if (st->export_idx >= 0 && (size_t)st->export_idx < ctx->export_count &&
        ctx->exports[st->export_idx].active_streams > 0) {
        ctx->exports[st->export_idx].active_streams--;
    }
    if (st->tx_local) {
        ring_release(&ctx->ring_pool, &ctx->ring_pool_count, st->tx_local);
        st->tx_local = NULL;
    }
    mux_unlink_stream(ctx, st);
    free(st);
}

static void mux_update_stream_poll(proxy_ctx_t *ctx, mux_stream_t *st) {
    if (st->local_fd < 0) return;
    uint32_t mask = ORB_POLL_NONE;
    if (st->local_connecting) {
        mask = ORB_POLL_WRITE;
    } else {
        bool congested = mux_tx_congested(ctx);
        if (congested && ctx->mux.use_shm) ctx->mux.shm_tx_paused = true;
        if (!st->local_eof && st->send_win > 0 && mux_tunnel_ready(ctx) && !congested) {
            mask |= ORB_POLL_READ;
        }
        if (st->tx_local && st->tx_local->len > 0) {
            mask |= ORB_POLL_WRITE;
        }
    }
    (void)poller_set(ctx->poller, st->local_fd, mask);
}

static void mux_maybe_finish_stream(proxy_ctx_t *ctx, mux_stream_t *st) {
    if (st->remote_eof && !st->local_shut_wr && !st->local_connecting &&
        (!st->tx_local || st->tx_local->len == 0)) {
        (void)shutdown(st->local_fd, SHUT_WR);
        st->local_shut_wr = true;
    }
    if (st->local_eof && st->local_shut_wr) {
        mux_destroy_stream(ctx, st, false);
    }
}

static void mux_maybe_grant_window(proxy_ctx_t *ctx, mux_stream_t *st, uint32_t consumed) {
    if (consumed == 0 || st->remote_eof) return;
    st->recv_unacked += consumed;
    if (st->recv_unacked >= ORB_MUX_WIN_REFILL) {
        uint32_t delta = st->recv_unacked;
        st->recv_unacked = 0;
        (void)mux_send_frame(ctx, MUX_FRAME_WINDOW, st->id, NULL, 0, delta);
    }
}

static void mux_update_tunnel_poll(proxy_ctx_t *ctx) {
    if (ctx->mux.tunnel_fd < 0) return;
    if (ctx->mux.connecting) {
        (void)poller_set(ctx->poller, ctx->mux.tunnel_fd, ORB_POLL_WRITE);
        return;
    }
    uint32_t mask = ORB_POLL_READ;
    if (!ctx->mux.use_shm) {
        bool want_w = (ctx->mux.tx_ring && ctx->mux.tx_ring->len > 0);
#if defined(__linux__)
        if (ctx->mux.splice_rem > 0) want_w = true;
#endif
        if (want_w) mask |= ORB_POLL_WRITE;
    }
    (void)poller_set(ctx->poller, ctx->mux.tunnel_fd, mask);
}

static void mux_close_tunnel(proxy_ctx_t *ctx) {
    if (ctx->mux.tunnel_fd >= 0) {
        fd_unregister(ctx, ctx->mux.tunnel_fd);
        close(ctx->mux.tunnel_fd);
        ctx->mux.tunnel_fd = -1;
    }
    if (ctx->mux.use_shm && ctx->mux.shm_ready) {
        orb_shm_close(&ctx->mux.shm);
        ctx->mux.shm_ready = false;
    }
    ctx->mux.connecting = false;
    ctx->mux.rx_pos = 0;
    ctx->mux.rx_len = 0;
    if (ctx->mux.tx_ring) {
        ctx->mux.tx_ring->head = ctx->mux.tx_ring->tail = ctx->mux.tx_ring->len = 0;
    }
#if defined(__linux__)
    if (ctx->mux.splice_rem > 0) {
        if (ctx->mux.egress_pipe[0] >= 0) close(ctx->mux.egress_pipe[0]);
        if (ctx->mux.egress_pipe[1] >= 0) close(ctx->mux.egress_pipe[1]);
        if (pipe2(ctx->mux.egress_pipe, O_NONBLOCK | O_CLOEXEC) == 0) {
            (void)fcntl(ctx->mux.egress_pipe[1], F_SETPIPE_SZ, ORB_PIPE_TARGET_SZ);
        } else {
            ctx->mux.egress_pipe[0] = ctx->mux.egress_pipe[1] = -1;
        }
        ctx->mux.splice_rem = 0;
    }
#endif
    while (ctx->mux.stream_head) {
        mux_destroy_stream(ctx, ctx->mux.stream_head, false);
    }
    if (ctx->mux.enabled && !ctx->mux.is_server) {
        ctx->mux.next_reconnect_ms = now_ms() + ctx->mux.reconnect_backoff_ms;
        if (ctx->mux.reconnect_backoff_ms < 2000) ctx->mux.reconnect_backoff_ms *= 2;
    }
}

static void mux_try_connect(proxy_ctx_t *ctx) {
    if (!ctx->mux.enabled || ctx->mux.is_server || ctx->mux.tunnel_fd >= 0) return;
    bool in_prog = false;
    int fd = start_connect(&ctx->mux.ep, &in_prog);
    if (fd < 0) {
        ctx->mux.next_reconnect_ms = now_ms() + ctx->mux.reconnect_backoff_ms;
        if (ctx->mux.reconnect_backoff_ms < 2000) ctx->mux.reconnect_backoff_ms *= 2;
        return;
    }
    ctx->mux.tunnel_fd = fd;
    ctx->mux.connecting = in_prog;
    ctx->mux.shm_ready = false;
    ctx->mux.next_stream_id = 1; /* odd IDs for connector */
    fd_register(ctx, fd, FD_MUX_TUNNEL, NULL, -1);
    mux_update_tunnel_poll(ctx);
    if (!in_prog && !ctx->mux.use_shm) {
        ctx->mux.reconnect_backoff_ms = 100;
        log_info("ORBMUX v2 tunnel connected to %s", ctx->mux.ep.raw);
    }
}

static void mux_handle_accept(proxy_ctx_t *ctx) {
    for (;;) {
        int fd = accept(ctx->mux.listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
        }
        if (set_nonblock_cloexec(fd) < 0) {
            close(fd);
            continue;
        }
        tune_tunnel_socket(fd, ctx->mux.ep.kind);
        if (ctx->mux.tunnel_fd >= 0) {
            log_info("replacing existing mux tunnel connection");
            mux_close_tunnel(ctx);
        }

        if (ctx->mux.use_shm) {
            if (ctx->mux.use_dax) {
                if (orb_shm_open_dax(&ctx->mux.shm, ctx->mux.dax_path, ORB_SHM_DEFAULT_SZ, true) < 0) {
                    log_err("orb_shm_open_dax(%s) failed: %s", ctx->mux.dax_path, strerror(errno));
                    close(fd);
                    continue;
                }
                uint8_t ready = 'R';
                if (write_nosig(fd, &ready, 1) != 1) {
                    log_err("dax ready handshake send failed: %s", strerror(errno));
                    orb_shm_close(&ctx->mux.shm);
                    close(fd);
                    continue;
                }
                ctx->mux.shm_ready = true;
                log_info("ORBMUX v2 cross-VM DAX SHM tunnel (%u MiB duplex, file=%s) ready on %s",
                         (ORB_SHM_DEFAULT_SZ * 2U) / (1024U * 1024U), ctx->mux.dax_path, ctx->mux.ep.raw);
            } else {
                if (orb_shm_create(&ctx->mux.shm, ORB_SHM_DEFAULT_SZ) < 0) {
                    log_err("orb_shm_create failed: %s", strerror(errno));
                    close(fd);
                    continue;
                }
                /* Hand SHM backing FD to connecting peer via SCM_RIGHTS */
                if (send_fd_scm_rights(fd, ctx->mux.shm.shm_fd) < 0) {
                    log_err("send_fd_scm_rights(shm_fd) failed: %s", strerror(errno));
                    orb_shm_close(&ctx->mux.shm);
                    close(fd);
                    continue;
                }
                ctx->mux.shm_ready = true;
                log_info("ORBMUX v2 SHM double-mapped tunnel (%u MiB duplex) ready on %s",
                         (ORB_SHM_DEFAULT_SZ * 2U) / (1024U * 1024U), ctx->mux.ep.raw);
            }
        } else {
            log_info("ORBMUX v2 tunnel accepted on %s", ctx->mux.ep.raw);
        }

        ctx->mux.tunnel_fd = fd;
        ctx->mux.connecting = false;
        ctx->mux.next_stream_id = 2; /* even IDs for listener */
        fd_register(ctx, fd, FD_MUX_TUNNEL, NULL, -1);
        mux_update_tunnel_poll(ctx);
    }
}

/* Drains all ready frames directly from SHM / DAX RX ring (0 syscalls, 0 memcpy on fast path!) */
static bool mux_shm_drain_rx(proxy_ctx_t *ctx) {
    if (!ctx->mux.use_shm || !ctx->mux.shm_ready) return false;

    bool did_work = false;
    for (int batch = 0; batch < 16; batch++) {
        size_t avail = shm_total_rx_avail(&ctx->mux.shm);
        if (avail < ORBMUX_HDR_SIZE) break;

        size_t consumed = 0;
        uint64_t rbase = ctx->mux.shm.cached_rx_r;
        while (avail - consumed >= ORBMUX_HDR_SIZE) {
            mux_hdr_t hdr;
            shm_copy_out(&ctx->mux.shm, rbase + consumed, (uint8_t *)&hdr, ORBMUX_HDR_SIZE);
            uint32_t plen = (hdr.type == MUX_FRAME_OPEN || hdr.type == MUX_FRAME_DATA) ? hdr.length : 0;
            if (plen > ORB_MUX_MAX_FRAME) {
                log_err("shm mux invalid frame payload %u", plen);
                mux_close_tunnel(ctx);
                return true;
            }
            if (avail - consumed < ORBMUX_HDR_SIZE + plen) break;

            const uint8_t *payload = NULL;
            if (plen > 0) {
                uint64_t ppos = rbase + consumed + ORBMUX_HDR_SIZE;
                size_t poff = (size_t)(ppos & ctx->mux.shm.mask);
                if (!ctx->mux.shm.linear_mode || poff + plen <= ctx->mux.shm.cap) {
                    payload = ctx->mux.shm.rx_ring + poff;
                } else {
                    shm_copy_out(&ctx->mux.shm, ppos, ctx->scratch_buf, plen);
                    payload = ctx->scratch_buf;
                }
            }

            mux_dispatch_frame(ctx, &hdr, payload);
            if (!ctx->mux.shm_ready) return true;
            consumed += ORBMUX_HDR_SIZE + plen;
        }
        if (consumed == 0) break;
        orb_shm_read_commit(&ctx->mux.shm, consumed);
        shm_maybe_ring_doorbell(ctx);
        did_work = true;
    }

    if (ctx->mux.shm_tx_paused && !mux_tx_congested(ctx)) {
        ctx->mux.shm_tx_paused = false;
        mux_pause_or_resume_all_streams(ctx);
    }
    return did_work;
}

static void mux_handle_stream_local_io(proxy_ctx_t *ctx, mux_stream_t *st, uint32_t ev) {
    if (st->local_connecting) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(st->local_fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            ctx->stats.connect_errors++;
            mux_destroy_stream(ctx, st, true);
            return;
        }
        st->local_connecting = false;
        if (st->tx_local && st->tx_local->len > 0) {
            ssize_t w = ring_flush_fd(st->tx_local, st->local_fd);
            if (w > 0) {
                ctx->stats.total_bytes += (uint64_t)w;
                ctx->stats.mux_bytes += (uint64_t)w;
                mux_maybe_grant_window(ctx, st, (uint32_t)w);
                if (st->tx_local->len == 0) {
                    ring_release(&ctx->ring_pool, &ctx->ring_pool_count, st->tx_local);
                    st->tx_local = NULL;
                }
            } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                mux_destroy_stream(ctx, st, true);
                return;
            }
        }
        mux_maybe_finish_stream(ctx, st);
        if (!mux_find_stream(ctx, st->id)) return;
        mux_update_stream_poll(ctx, st);
    }

    if ((ev & ORB_POLL_WRITE) && st->tx_local && st->tx_local->len > 0) {
        ssize_t w = ring_flush_fd(st->tx_local, st->local_fd);
        if (w > 0) {
            ctx->stats.total_bytes += (uint64_t)w;
            ctx->stats.mux_bytes += (uint64_t)w;
            mux_maybe_grant_window(ctx, st, (uint32_t)w);
            if (st->tx_local->len == 0) {
                ring_release(&ctx->ring_pool, &ctx->ring_pool_count, st->tx_local);
                st->tx_local = NULL;
            }
        } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            mux_destroy_stream(ctx, st, true);
            return;
        }
        mux_maybe_finish_stream(ctx, st);
        if (!mux_find_stream(ctx, st->id)) return;
    }

    if ((ev & (ORB_POLL_READ | ORB_POLL_EOF)) && !st->local_eof && mux_tunnel_ready(ctx)) {
        for (int iter = 0; iter < 16; iter++) {
            if (st->send_win == 0) break;
            uint32_t max_chunk = st->send_win < ORB_MUX_MAX_FRAME ? st->send_win : ORB_MUX_MAX_FRAME;

            /* Path 1: Lock-Free SHM / Cross-VM DAX Tunnel (reads directly into peer SHM, 0 tunnel syscalls!) */
            if (ctx->mux.use_shm) {
                /* Reserve 64 KiB headroom so 12B control frames (WINDOW/FIN/RST/OPEN) can never starve */
                const size_t ctrl_reserve = 65536;
                size_t total_avail = shm_total_tx_avail(&ctx->mux.shm);
                if (total_avail <= ORBMUX_HDR_SIZE + ctrl_reserve) {
                    ctx->mux.shm_tx_paused = true;
                    shm_maybe_ring_doorbell(ctx);
                    break;
                }
                size_t room = total_avail - ORBMUX_HDR_SIZE - ctrl_reserve;
                if (room > max_chunk) room = max_chunk;

                size_t contig = 0;
                uint8_t *slot = orb_shm_write_acquire(&ctx->mux.shm, &contig);
                /* For UDP, never pass a smaller buffer than max datagram (65535) or kernel truncates */
                bool direct_slot = st->is_udp
                    ? (contig >= ORBMUX_HDR_SIZE + 65536 && room >= 65535)
                    : (!ctx->mux.shm.linear_mode || contig > ORBMUX_HDR_SIZE + 256);
                ssize_t n;
                if (direct_slot) {
                    size_t rsz = room;
                    if (!st->is_udp && rsz > contig - ORBMUX_HDR_SIZE) rsz = contig - ORBMUX_HDR_SIZE;
                    n = read(st->local_fd, slot + ORBMUX_HDR_SIZE, rsz);
                } else {
                    size_t rsz = st->is_udp ? 65535 : room;
                    n = read(st->local_fd, ctx->scratch_buf, rsz);
                }
                if (n > 0 || (st->is_udp && n == 0)) {
                    if (st->is_udp) st->udp_last_ms = now_ms();
                    if (!direct_slot && (size_t)n > room) {
                        /* UDP datagram larger than current SHM room: drop gracefully */
                        continue;
                    }
                    mux_hdr_t hdr = {
                        .version = ORBMUX_VERSION,
                        .type = MUX_FRAME_DATA,
                        .flags = st->is_udp ? MUX_FLAG_UDP : 0,
                        .stream_id = st->id,
                        .length = (uint32_t)n
                    };
                    if (direct_slot) {
                        memcpy(slot, &hdr, ORBMUX_HDR_SIZE);
                    } else {
                        uint64_t pos = ctx->mux.shm.cached_tx_w;
                        shm_write_bytes(&ctx->mux.shm, pos, (const uint8_t *)&hdr, ORBMUX_HDR_SIZE);
                        if (n > 0) {
                            shm_write_bytes(&ctx->mux.shm, pos + ORBMUX_HDR_SIZE, ctx->scratch_buf, (size_t)n);
                        }
                    }
                    orb_shm_write_commit(&ctx->mux.shm, ORBMUX_HDR_SIZE + (size_t)n);
                    shm_maybe_ring_doorbell(ctx);

                    if ((uint32_t)n <= st->send_win) st->send_win -= (uint32_t)n;
                    else st->send_win = 0;
                    ctx->stats.total_bytes += (uint64_t)n;
                    ctx->stats.mux_bytes += (uint64_t)n;
                    if (st->route_idx >= 0) ctx->routes[st->route_idx].bytes_c2u += (uint64_t)n;
                    continue;
                } else if (n == 0) {
                    st->local_eof = true;
                    (void)mux_send_frame(ctx, MUX_FRAME_FIN, st->id, NULL, 0, 0);
                    mux_maybe_finish_stream(ctx, st);
                    return;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    mux_destroy_stream(ctx, st, true);
                    return;
                }
            }

            if (mux_tx_congested(ctx)) break;

#if defined(__linux__)
            /* Path 2: Linux TRUE ZERO-COPY mux egress over TCP/vsock via splice(2) */
            if (!st->is_udp && ctx->mux.egress_pipe[0] >= 0 && ctx->mux.tx_ring->len == 0 && ctx->mux.splice_rem == 0) {
                ssize_t sp = splice(st->local_fd, NULL, ctx->mux.egress_pipe[1], NULL,
                                    max_chunk, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                if (sp > 0) {
                    mux_hdr_t hdr = {
                        .version = ORBMUX_VERSION,
                        .type = MUX_FRAME_DATA,
                        .flags = 0,
                        .stream_id = st->id,
                        .length = (uint32_t)sp
                    };
                    int one = 1, zero = 0;
                    bool is_tcp = (ctx->mux.ep.kind == EP_TCP);
                    if (is_tcp) (void)setsockopt(ctx->mux.tunnel_fd, IPPROTO_TCP, TCP_CORK, &one, sizeof(one));

                    ssize_t hw = write_nosig(ctx->mux.tunnel_fd, &hdr, ORBMUX_HDR_SIZE);
                    if (hw < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) hw = 0;
                    if (hw < 0) {
                        if (is_tcp) (void)setsockopt(ctx->mux.tunnel_fd, IPPROTO_TCP, TCP_CORK, &zero, sizeof(zero));
                        mux_close_tunnel(ctx);
                        return;
                    }
                    if ((size_t)hw < ORBMUX_HDR_SIZE) {
                        (void)ring_push(ctx->mux.tx_ring, ((const uint8_t *)&hdr) + hw, ORBMUX_HDR_SIZE - (size_t)hw);
                        ctx->mux.splice_rem = (size_t)sp;
                    } else {
                        ssize_t sw = splice(ctx->mux.egress_pipe[0], NULL, ctx->mux.tunnel_fd, NULL,
                                            (size_t)sp, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                        if (sw < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) sw = 0;
                        if (sw < 0) {
                            if (is_tcp) (void)setsockopt(ctx->mux.tunnel_fd, IPPROTO_TCP, TCP_CORK, &zero, sizeof(zero));
                            mux_close_tunnel(ctx);
                            return;
                        }
                        ctx->stats.splice_bytes += (uint64_t)sw;
                        ctx->mux.splice_rem = (size_t)sp - (size_t)sw;
                    }
                    if (is_tcp) (void)setsockopt(ctx->mux.tunnel_fd, IPPROTO_TCP, TCP_CORK, &zero, sizeof(zero));

                    st->send_win -= (uint32_t)sp;
                    ctx->stats.total_bytes += (uint64_t)sp;
                    ctx->stats.mux_bytes += (uint64_t)sp;
                    if (st->route_idx >= 0) ctx->routes[st->route_idx].bytes_c2u += (uint64_t)sp;

                    if (ctx->mux.splice_rem > 0) {
                        mux_update_tunnel_poll(ctx);
                        mux_pause_or_resume_all_streams(ctx);
                        return;
                    }
                    continue;
                } else if (sp == 0) {
                    st->local_eof = true;
                    (void)mux_send_frame(ctx, MUX_FRAME_FIN, st->id, NULL, 0, 0);
                    mux_maybe_finish_stream(ctx, st);
                    return;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else if (errno != EINVAL) {
                    mux_destroy_stream(ctx, st, true);
                    return;
                }
            }
#endif

            /* Path 3: Zero-memcpy single-write framing into TCP/vsock tunnel */
            uint8_t *frame_buf = ctx->scratch_buf;
            ssize_t n = read(st->local_fd, frame_buf + ORBMUX_HDR_SIZE, st->is_udp ? 65535 : max_chunk);
            if (n > 0 || (st->is_udp && n == 0)) {
                if (st->is_udp) st->udp_last_ms = now_ms();
                mux_hdr_t *hdr = (mux_hdr_t *)frame_buf;
                hdr->version = ORBMUX_VERSION;
                hdr->type = MUX_FRAME_DATA;
                hdr->flags = st->is_udp ? MUX_FLAG_UDP : 0;
                hdr->stream_id = st->id;
                hdr->length = (uint32_t)n;

                size_t total = ORBMUX_HDR_SIZE + (size_t)n;
                if (ctx->mux.tx_ring->len == 0) {
                    ssize_t w = write_nosig(ctx->mux.tunnel_fd, frame_buf, total);
                    if (w < 0) {
                        if (errno != EAGAIN && errno != EWOULDBLOCK) {
                            mux_close_tunnel(ctx);
                            return;
                        }
                        w = 0;
                    }
                    if ((size_t)w < total) {
                        if (ring_push(ctx->mux.tx_ring, frame_buf + w, total - (size_t)w) < total - (size_t)w) {
                            mux_close_tunnel(ctx);
                            return;
                        }
                        mux_update_tunnel_poll(ctx);
                    }
                } else {
                    if (ring_push(ctx->mux.tx_ring, frame_buf, total) < total) {
                        mux_close_tunnel(ctx);
                        return;
                    }
                    mux_update_tunnel_poll(ctx);
                }

                st->send_win -= (uint32_t)n;
                ctx->stats.total_bytes += (uint64_t)n;
                ctx->stats.mux_bytes += (uint64_t)n;
                ctx->stats.buffered_bytes += (uint64_t)n;
                if (st->route_idx >= 0) ctx->routes[st->route_idx].bytes_c2u += (uint64_t)n;

                if (mux_tx_congested(ctx)) {
                    mux_pause_or_resume_all_streams(ctx);
                    break;
                }
            } else if (n == 0) {
                st->local_eof = true;
                (void)mux_send_frame(ctx, MUX_FRAME_FIN, st->id, NULL, 0, 0);
                mux_maybe_finish_stream(ctx, st);
                return;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                mux_destroy_stream(ctx, st, true);
                return;
            }
        }
    }

    if (ev & ORB_POLL_ERR) {
        mux_destroy_stream(ctx, st, true);
        return;
    }

    mux_update_stream_poll(ctx, st);
}

static void mux_dispatch_frame(proxy_ctx_t *ctx, const mux_hdr_t *hdr, const uint8_t *payload) {
    if (hdr->version != ORBMUX_VERSION) {
        log_err("mux protocol version mismatch: %u", hdr->version);
        mux_close_tunnel(ctx);
        return;
    }

    switch (hdr->type) {
    case MUX_FRAME_PING:
        (void)mux_send_frame(ctx, MUX_FRAME_PONG, 0, NULL, 0, 0);
        return;
    case MUX_FRAME_PONG:
        return;

    case MUX_FRAME_OPEN: {
        char svc[ORB_MAX_SVC_NAME];
        if (hdr->length == 0 || hdr->length >= sizeof(svc)) {
            (void)mux_send_frame(ctx, MUX_FRAME_RST, hdr->stream_id, NULL, 0, 0);
            return;
        }
        memcpy(svc, payload, hdr->length);
        svc[hdr->length] = '\0';

        int ex_idx = -1;
        endpoint_t target_ep;
        memset(&target_ep, 0, sizeof(target_ep));

        /* 1. Exact export match */
        for (size_t i = 0; i < ctx->export_count; i++) {
            if (strcmp(ctx->exports[i].service, svc) == 0) {
                ex_idx = (int)i;
                target_ep = ctx->exports[i].target_ep;
                break;
            }
        }
        /* 2. Dynamic wildcard export match: e.g. export:tcp:* -> tcp://127.0.0.1:* matched by svc="tcp:25566" */
        if (ex_idx < 0) {
            for (size_t i = 0; i < ctx->export_count; i++) {
                const char *esvc = ctx->exports[i].service;
                size_t elen = strlen(esvc);
                if (elen >= 2 && esvc[elen - 1] == '*' && ctx->exports[i].target_ep.wildcard_port) {
                    size_t plen = elen - 1;
                    if (strncmp(svc, esvc, plen) == 0) {
                        char *end = NULL;
                        unsigned long port = strtoul(svc + plen, &end, 10);
                        if (end && *end == '\0' && port > 0 && port <= 65535) {
                            ex_idx = (int)i;
                            target_ep = ctx->exports[i].target_ep;
                            target_ep.port = (uint16_t)port;
                            target_ep.wildcard_port = false;
                            break;
                        }
                    }
                }
            }
        }
        if (ex_idx < 0) {
            (void)mux_send_frame(ctx, MUX_FRAME_RST, hdr->stream_id, NULL, 0, 0);
            return;
        }

        bool in_prog = false;
        int lfd = start_connect(&target_ep, &in_prog);
        if (lfd < 0) {
            ctx->stats.connect_errors++;
            (void)mux_send_frame(ctx, MUX_FRAME_RST, hdr->stream_id, NULL, 0, 0);
            return;
        }

        mux_stream_t *st = calloc(1, sizeof(*st));
        if (!st) {
            close(lfd);
            (void)mux_send_frame(ctx, MUX_FRAME_RST, hdr->stream_id, NULL, 0, 0);
            return;
        }
        st->id = hdr->stream_id;
        st->local_fd = lfd;
        st->route_idx = -1;
        st->export_idx = ex_idx;
        st->local_connecting = in_prog;
        st->is_udp = (target_ep.kind == EP_UDP) || ((hdr->flags & MUX_FLAG_UDP) != 0);
        if (st->is_udp) st->udp_last_ms = now_ms();
        st->send_win = ORB_MUX_INIT_WIN;
        ctx->exports[ex_idx].total_streams++;
        ctx->exports[ex_idx].active_streams++;

        mux_insert_stream(ctx, st);
        fd_register(ctx, lfd, FD_MUX_STREAM_LOCAL, st, -1);
        mux_update_stream_poll(ctx, st);
        return;
    }

    case MUX_FRAME_DATA: {
        mux_stream_t *st = mux_find_stream(ctx, hdr->stream_id);
        if (!st) return;

        /* UDP datagram path: 1 frame = 1 datagram, zero coalescing */
        if (st->is_udp) {
            st->udp_last_ms = now_ms();
            if (st->udp_host_side) {
                if (st->route_idx >= 0 && (size_t)st->route_idx < ctx->route_count &&
                    ctx->routes[st->route_idx].listen_fd >= 0) {
                    ssize_t w = sendto(ctx->routes[st->route_idx].listen_fd,
                                       payload, hdr->length, 0,
                                       (const struct sockaddr *)&st->udp_peer, st->udp_peer_len);
                    if (w > 0) {
                        ctx->stats.total_bytes += (uint64_t)w;
                        ctx->stats.mux_bytes += (uint64_t)w;
                        ctx->routes[st->route_idx].bytes_u2c += (uint64_t)w;
                    }
                }
            } else if (st->local_fd >= 0) {
                ssize_t w = write_nosig(st->local_fd, payload, hdr->length);
                if (w > 0) {
                    ctx->stats.total_bytes += (uint64_t)w;
                    ctx->stats.mux_bytes += (uint64_t)w;
                }
            }
            mux_maybe_grant_window(ctx, st, hdr->length ? hdr->length : 1);
            return;
        }

        if (hdr->length == 0) return;

        /* Zero-memcpy direct write from SHM / rx_buf into local_fd */
        size_t off = 0;
        if (!st->local_connecting && (!st->tx_local || st->tx_local->len == 0)) {
            ssize_t w = write_nosig(st->local_fd, payload, hdr->length);
            if (w > 0) {
                off = (size_t)w;
                ctx->stats.total_bytes += (uint64_t)w;
                ctx->stats.mux_bytes += (uint64_t)w;
                if (st->route_idx >= 0) ctx->routes[st->route_idx].bytes_u2c += (uint64_t)w;
                mux_maybe_grant_window(ctx, st, (uint32_t)w);
            } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                mux_destroy_stream(ctx, st, true);
                return;
            }
        }
        if (off < hdr->length) {
            size_t rem = hdr->length - off;
            if (!st->tx_local) {
                st->tx_local = ring_acquire(&ctx->ring_pool, &ctx->ring_pool_count, ORB_STREAM_RING_CAP);
                if (!st->tx_local) {
                    mux_destroy_stream(ctx, st, true);
                    return;
                }
            }
            if (ring_grow(st->tx_local, rem, ORB_MUX_INIT_WIN * 2) < 0) {
                mux_destroy_stream(ctx, st, true);
                return;
            }
            (void)ring_push(st->tx_local, payload + off, rem);
            mux_update_stream_poll(ctx, st);
        }
        return;
    }

    case MUX_FRAME_WINDOW: {
        mux_stream_t *st = mux_find_stream(ctx, hdr->stream_id);
        if (!st) return;
        st->send_win += hdr->length;
        mux_update_stream_poll(ctx, st);
        return;
    }

    case MUX_FRAME_FIN: {
        mux_stream_t *st = mux_find_stream(ctx, hdr->stream_id);
        if (!st) return;
        st->remote_eof = true;
        mux_maybe_finish_stream(ctx, st);
        return;
    }

    case MUX_FRAME_RST: {
        mux_stream_t *st = mux_find_stream(ctx, hdr->stream_id);
        if (st) mux_destroy_stream(ctx, st, false);
        return;
    }

    default:
        log_err("mux unknown frame type %u", hdr->type);
        mux_close_tunnel(ctx);
        return;
    }
}

static void mux_handle_tunnel_io(proxy_ctx_t *ctx, uint32_t ev) {
    if (ctx->mux.connecting) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(ctx->mux.tunnel_fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            mux_close_tunnel(ctx);
            return;
        }
        ctx->mux.connecting = false;
        ctx->mux.reconnect_backoff_ms = 100;
        mux_update_tunnel_poll(ctx);
        if (!ctx->mux.use_shm) {
            log_info("ORBMUX v2 tunnel connected to %s", ctx->mux.ep.raw);
        }
    }

    /* SHM / DAX mode: first readable event completes handshake; subsequent events are wakeups */
    if (ctx->mux.use_shm) {
        if (!ctx->mux.shm_ready) {
            if (ev & (ORB_POLL_READ | ORB_POLL_EOF)) {
                if (ctx->mux.use_dax) {
                    uint8_t ready = 0;
                    ssize_t r = read(ctx->mux.tunnel_fd, &ready, 1);
                    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
                    if (r != 1 || ready != 'R') {
                        mux_close_tunnel(ctx);
                        return;
                    }
                    if (orb_shm_open_dax(&ctx->mux.shm, ctx->mux.dax_path, ORB_SHM_DEFAULT_SZ, false) < 0) {
                        log_err("orb_shm_open_dax(%s) attach failed: %s", ctx->mux.dax_path, strerror(errno));
                        mux_close_tunnel(ctx);
                        return;
                    }
                    ctx->mux.shm_ready = true;
                    ctx->mux.reconnect_backoff_ms = 100;
                    log_info("ORBMUX v2 cross-VM DAX SHM tunnel attached (%u MiB duplex, file=%s) via %s",
                             (ctx->mux.shm.cap * 2U) / (1024U * 1024U), ctx->mux.dax_path, ctx->mux.ep.raw);
                    mux_shm_drain_rx(ctx);
                } else {
                    int shm_fd = recv_fd_scm_rights(ctx->mux.tunnel_fd);
                    if (shm_fd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                        mux_close_tunnel(ctx);
                        return;
                    }
                    if (orb_shm_attach(&ctx->mux.shm, shm_fd, false) < 0) {
                        log_err("orb_shm_attach failed: %s", strerror(errno));
                        close(shm_fd);
                        mux_close_tunnel(ctx);
                        return;
                    }
                    ctx->mux.shm_ready = true;
                    ctx->mux.reconnect_backoff_ms = 100;
                    log_info("ORBMUX v2 SHM double-mapped tunnel attached (%u MiB duplex) via %s",
                             (ctx->mux.shm.cap * 2U) / (1024U * 1024U), ctx->mux.ep.raw);
                    mux_shm_drain_rx(ctx);
                }
            }
            return;
        }
        if (ev & (ORB_POLL_READ | ORB_POLL_EOF)) {
            uint8_t discard[64];
            ssize_t r = read(ctx->mux.tunnel_fd, discard, sizeof(discard));
            if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                log_info("SHM doorbell peer closed");
                mux_close_tunnel(ctx);
                return;
            }
            mux_shm_drain_rx(ctx);
        }
        if ((ev & ORB_POLL_ERR) && ctx->mux.tunnel_fd >= 0) {
            mux_close_tunnel(ctx);
        }
        return;
    }

    if (ev & ORB_POLL_WRITE) {
        bool was_congested = mux_tx_congested(ctx);
        if (ctx->mux.tx_ring->len > 0) {
            ssize_t w = ring_flush_fd(ctx->mux.tx_ring, ctx->mux.tunnel_fd);
            if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                mux_close_tunnel(ctx);
                return;
            }
        }
#if defined(__linux__)
        if (ctx->mux.tx_ring->len == 0 && ctx->mux.splice_rem > 0) {
            ssize_t sw = splice(ctx->mux.egress_pipe[0], NULL, ctx->mux.tunnel_fd, NULL,
                                ctx->mux.splice_rem, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            if (sw > 0) {
                ctx->stats.splice_bytes += (uint64_t)sw;
                ctx->mux.splice_rem -= (size_t)sw;
            } else if (sw < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                mux_close_tunnel(ctx);
                return;
            }
        }
#endif
        mux_update_tunnel_poll(ctx);
        if (was_congested && !mux_tx_congested(ctx)) {
            mux_pause_or_resume_all_streams(ctx);
        }
    }

    if (ev & (ORB_POLL_READ | ORB_POLL_EOF)) {
        for (int iter = 0; iter < 16; iter++) {
            if (ctx->mux.tunnel_fd < 0) return;

            /* Zero-memmove cursor: only compact if buffer tail is almost full */
            if (ctx->mux.rx_pos == ctx->mux.rx_len) {
                ctx->mux.rx_pos = ctx->mux.rx_len = 0;
            } else if (ctx->mux.rx_cap - ctx->mux.rx_len < ORB_MUX_MAX_FRAME + ORBMUX_HDR_SIZE) {
                size_t rem = ctx->mux.rx_len - ctx->mux.rx_pos;
                memmove(ctx->mux.rx_buf, ctx->mux.rx_buf + ctx->mux.rx_pos, rem);
                ctx->mux.rx_pos = 0;
                ctx->mux.rx_len = rem;
            }

            size_t avail = ctx->mux.rx_cap - ctx->mux.rx_len;
            ssize_t n = read(ctx->mux.tunnel_fd, ctx->mux.rx_buf + ctx->mux.rx_len, avail);
            if (n > 0) {
                ctx->mux.rx_len += (size_t)n;
                while (ctx->mux.rx_len - ctx->mux.rx_pos >= ORBMUX_HDR_SIZE) {
                    mux_hdr_t hdr;
                    memcpy(&hdr, ctx->mux.rx_buf + ctx->mux.rx_pos, ORBMUX_HDR_SIZE);
                    uint32_t plen = (hdr.type == MUX_FRAME_OPEN || hdr.type == MUX_FRAME_DATA) ? hdr.length : 0;
                    if (plen > ORB_MUX_MAX_FRAME) {
                        log_err("mux invalid frame payload length %u", plen);
                        mux_close_tunnel(ctx);
                        return;
                    }
                    if (ctx->mux.rx_len - ctx->mux.rx_pos < ORBMUX_HDR_SIZE + plen) {
                        break;
                    }
                    mux_dispatch_frame(ctx, &hdr, ctx->mux.rx_buf + ctx->mux.rx_pos + ORBMUX_HDR_SIZE);
                    if (ctx->mux.tunnel_fd < 0) return;
                    ctx->mux.rx_pos += ORBMUX_HDR_SIZE + plen;
                }
                if (ctx->mux.rx_pos == ctx->mux.rx_len) {
                    ctx->mux.rx_pos = ctx->mux.rx_len = 0;
                }
            } else if (n == 0) {
                log_info("mux tunnel peer closed connection");
                mux_close_tunnel(ctx);
                return;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                mux_close_tunnel(ctx);
                return;
            }
        }
    }

    if ((ev & ORB_POLL_ERR) && ctx->mux.tunnel_fd >= 0) {
        mux_close_tunnel(ctx);
    }
}

/* ---------- Direct Zero-Copy Connections ---------- */

static void direct_dir_init(direct_dir_t *d) {
    memset(d, 0, sizeof(*d));
#if defined(__linux__)
    d->pipe_fd[0] = d->pipe_fd[1] = -1;
    if (pipe2(d->pipe_fd, O_NONBLOCK | O_CLOEXEC) == 0) {
        (void)fcntl(d->pipe_fd[1], F_SETPIPE_SZ, ORB_PIPE_TARGET_SZ);
        d->use_splice = true;
    }
#endif
}

static void direct_dir_cleanup(proxy_ctx_t *ctx, direct_dir_t *d) {
#if defined(__linux__)
    if (d->pipe_fd[0] >= 0) close(d->pipe_fd[0]);
    if (d->pipe_fd[1] >= 0) close(d->pipe_fd[1]);
    d->pipe_fd[0] = d->pipe_fd[1] = -1;
#endif
    if (d->ring) {
        ring_release(&ctx->ring_pool, &ctx->ring_pool_count, d->ring);
        d->ring = NULL;
    }
}

static size_t direct_dir_pending(const direct_dir_t *d) {
    size_t n = d->ring ? d->ring->len : 0;
#if defined(__linux__)
    n += d->pipe_bytes;
#endif
    return n;
}

static void direct_destroy(proxy_ctx_t *ctx, direct_conn_t *c) {
    if (!c) return;
    if (c->cfd >= 0) {
        fd_unregister(ctx, c->cfd);
        close(c->cfd);
    }
    if (c->ufd >= 0) {
        fd_unregister(ctx, c->ufd);
        close(c->ufd);
    }
    direct_dir_cleanup(ctx, &c->c2u);
    direct_dir_cleanup(ctx, &c->u2c);

    if (c->prev) c->prev->next = c->next;
    else ctx->direct_head = c->next;
    if (c->next) c->next->prev = c->prev;

    if (c->route_idx >= 0 && (size_t)c->route_idx < ctx->route_count &&
        ctx->routes[c->route_idx].active_conns > 0) {
        ctx->routes[c->route_idx].active_conns--;
    }
    if (ctx->stats.active_conns > 0) ctx->stats.active_conns--;
    free(c);
}

static void direct_update_poll(proxy_ctx_t *ctx, direct_conn_t *c) {
    if (c->u_connecting) {
        (void)poller_set(ctx->poller, c->cfd, ORB_POLL_NONE);
        (void)poller_set(ctx->poller, c->ufd, ORB_POLL_WRITE);
        return;
    }
    uint32_t cmask = ORB_POLL_NONE;
    uint32_t umask = ORB_POLL_NONE;

    size_t c2u_pend = direct_dir_pending(&c->c2u);
    size_t u2c_pend = direct_dir_pending(&c->u2c);

    if (!c->c2u.eof_in && c2u_pend < ORB_RING_CAP) cmask |= ORB_POLL_READ;
    if (u2c_pend > 0) cmask |= ORB_POLL_WRITE;

    if (!c->u2c.eof_in && u2c_pend < ORB_RING_CAP) umask |= ORB_POLL_READ;
    if (c2u_pend > 0) umask |= ORB_POLL_WRITE;

    (void)poller_set(ctx->poller, c->cfd, cmask);
    (void)poller_set(ctx->poller, c->ufd, umask);
}

static int direct_pump_dir(proxy_ctx_t *ctx, direct_dir_t *d, int src_fd, int dst_fd,
                           uint64_t *route_bytes) {
    if (d->ring && d->ring->len > 0) {
        ssize_t w = ring_flush_fd(d->ring, dst_fd);
        if (w > 0) {
            ctx->stats.total_bytes += (uint64_t)w;
            ctx->stats.buffered_bytes += (uint64_t)w;
            if (route_bytes) *route_bytes += (uint64_t)w;
            if (d->ring->len == 0) {
                ring_release(&ctx->ring_pool, &ctx->ring_pool_count, d->ring);
                d->ring = NULL;
            }
        } else if (w < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
            return -1;
        }
    }

#if defined(__linux__)
    if (d->use_splice) {
        for (int iter = 0; iter < 16; iter++) {
            if (d->pipe_bytes > 0) {
                ssize_t w = splice(d->pipe_fd[0], NULL, dst_fd, NULL,
                                   d->pipe_bytes, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                if (w > 0) {
                    d->pipe_bytes -= (size_t)w;
                    ctx->stats.total_bytes += (uint64_t)w;
                    ctx->stats.splice_bytes += (uint64_t)w;
                    if (route_bytes) *route_bytes += (uint64_t)w;
                } else if (w < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINVAL) {
                        d->use_splice = false;
                        break;
                    }
                    return -1;
                }
            }
            if (d->eof_in || d->pipe_bytes >= ORB_RING_CAP) break;
            ssize_t r = splice(src_fd, NULL, d->pipe_fd[1], NULL,
                               ORB_RING_CAP, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            if (r > 0) {
                d->pipe_bytes += (size_t)r;
            } else if (r == 0) {
                d->eof_in = true;
                break;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                if (errno == EINVAL) {
                    d->use_splice = false;
                    break;
                }
                return -1;
            }
        }
        if (d->use_splice && d->pipe_bytes > 0) {
            ssize_t w = splice(d->pipe_fd[0], NULL, dst_fd, NULL,
                               d->pipe_bytes, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            if (w > 0) {
                d->pipe_bytes -= (size_t)w;
                ctx->stats.total_bytes += (uint64_t)w;
                ctx->stats.splice_bytes += (uint64_t)w;
                if (route_bytes) *route_bytes += (uint64_t)w;
            } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                return -1;
            }
        }
    }
    if (!d->use_splice)
#endif
    {
        for (int iter = 0; iter < 16; iter++) {
            if (d->eof_in || (d->ring && d->ring->len > 0)) break;
            ssize_t r = read(src_fd, ctx->scratch_buf, ORB_RING_CAP);
            if (r > 0) {
                ssize_t w = write_nosig(dst_fd, ctx->scratch_buf, (size_t)r);
                if (w > 0) {
                    ctx->stats.total_bytes += (uint64_t)w;
                    ctx->stats.buffered_bytes += (uint64_t)w;
                    if (route_bytes) *route_bytes += (uint64_t)w;
                } else if (w < 0) {
                    if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;
                    w = 0;
                }
                if (w < r) {
                    if (!d->ring) {
                        d->ring = ring_acquire(&ctx->ring_pool, &ctx->ring_pool_count, ORB_RING_CAP);
                        if (!d->ring) return -1;
                    }
                    (void)ring_push(d->ring, ctx->scratch_buf + w, (size_t)(r - w));
                    break;
                }
            } else if (r == 0) {
                d->eof_in = true;
                break;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                return -1;
            }
        }
    }

    if (d->eof_in && !d->shut_out && direct_dir_pending(d) == 0) {
        (void)shutdown(dst_fd, SHUT_WR);
        d->shut_out = true;
    }
    return 0;
}

static void direct_handle_io(proxy_ctx_t *ctx, direct_conn_t *c, bool is_client, uint32_t ev) {
    if (c->u_connecting && !is_client) {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(c->ufd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            ctx->stats.connect_errors++;
            direct_destroy(ctx, c);
            return;
        }
        c->u_connecting = false;
        direct_update_poll(ctx, c);
        return;
    }

    uint64_t *c2u_cnt = (c->route_idx >= 0) ? &ctx->routes[c->route_idx].bytes_c2u : NULL;
    uint64_t *u2c_cnt = (c->route_idx >= 0) ? &ctx->routes[c->route_idx].bytes_u2c : NULL;

    if (ev & ORB_POLL_ERR) {
        direct_destroy(ctx, c);
        return;
    }

    if (is_client) {
        if ((ev & ORB_POLL_WRITE) && direct_dir_pending(&c->u2c) > 0) {
            if (direct_pump_dir(ctx, &c->u2c, c->ufd, c->cfd, u2c_cnt) < 0) {
                direct_destroy(ctx, c);
                return;
            }
        }
        if (ev & (ORB_POLL_READ | ORB_POLL_EOF)) {
            if (direct_pump_dir(ctx, &c->c2u, c->cfd, c->ufd, c2u_cnt) < 0) {
                direct_destroy(ctx, c);
                return;
            }
        }
    } else {
        if ((ev & ORB_POLL_WRITE) && direct_dir_pending(&c->c2u) > 0) {
            if (direct_pump_dir(ctx, &c->c2u, c->cfd, c->ufd, c2u_cnt) < 0) {
                direct_destroy(ctx, c);
                return;
            }
        }
        if (ev & (ORB_POLL_READ | ORB_POLL_EOF)) {
            if (direct_pump_dir(ctx, &c->u2c, c->ufd, c->cfd, u2c_cnt) < 0) {
                direct_destroy(ctx, c);
                return;
            }
        }
    }

    if (c->c2u.shut_out && c->u2c.shut_out) {
        direct_destroy(ctx, c);
        return;
    }
    direct_update_poll(ctx, c);
}

/* ---------- Zero-Hop SCM_RIGHTS FD-Handoff ---------- */

static void clear_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) {
        (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
}

static void fdpass_close_sent(proxy_ctx_t *ctx, fdpass_conn_t *fp) {
    fd_unregister(ctx, fp->cfd);
    close(fp->ufd);
    close(fp->cfd);
    free(fp);
}

static void fdpass_send_and_hold(proxy_ctx_t *ctx, int cfd, int ufd, int route_idx, fdpass_conn_t *fp) {
    clear_nonblock(ufd);
    if (send_fd_scm_rights(cfd, ufd) == 0) {
        ctx->stats.fdpass_handoffs++;
        /* Keep ufd alive until client receives SCM_RIGHTS and closes cfd (avoids macOS XNU close race) */
        if (!fp) fp = calloc(1, sizeof(*fp));
        if (fp) {
            fp->cfd = cfd;
            fp->ufd = ufd;
            fp->route_idx = route_idx;
            fd_register(ctx, cfd, FD_FDPASS_SENT, fp, route_idx);
            (void)poller_set(ctx->poller, cfd, ORB_POLL_READ);
            return;
        }
    }
    close(ufd);
    close(cfd);
    free(fp);
}

static void fdpass_finish(proxy_ctx_t *ctx, fdpass_conn_t *fp) {
    int err = 0;
    socklen_t elen = sizeof(err);
    fd_unregister(ctx, fp->ufd);
    if (getsockopt(fp->ufd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
        fdpass_send_and_hold(ctx, fp->cfd, fp->ufd, fp->route_idx, fp);
        return;
    }
    ctx->stats.connect_errors++;
    close(fp->ufd);
    close(fp->cfd);
    free(fp);
}

/* ---------- Route Accept Dispatcher ---------- */

static void route_handle_accept(proxy_ctx_t *ctx, int route_idx) {
    route_t *r = &ctx->routes[route_idx];
    for (;;) {
        int cfd = accept(r->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
        }
        if (set_nonblock_cloexec(cfd) < 0) {
            close(cfd);
            continue;
        }
        tune_stream_socket(cfd, r->listen_ep.kind == EP_TCP ? EP_TCP : EP_UNIX);
        r->total_conns++;

        /* Mode 1: Zero-hop SCM_RIGHTS FD-handoff */
        if (r->listen_ep.kind == EP_FDPASS) {
            bool in_prog = false;
            int ufd = start_connect(&r->target_ep, &in_prog);
            if (ufd < 0) {
                ctx->stats.connect_errors++;
                close(cfd);
                continue;
            }
            if (!in_prog) {
                fdpass_send_and_hold(ctx, cfd, ufd, route_idx, NULL);
            } else {
                fdpass_conn_t *fp = calloc(1, sizeof(*fp));
                if (!fp) {
                    close(ufd);
                    close(cfd);
                    continue;
                }
                fp->cfd = cfd;
                fp->ufd = ufd;
                fp->route_idx = route_idx;
                fd_register(ctx, ufd, FD_FDPASS_PENDING, fp, route_idx);
                (void)poller_set(ctx->poller, ufd, ORB_POLL_WRITE);
            }
            continue;
        }

        /* Mode 2: 0-RTT Binary Mux Tunnel route (SHM or TCP/vsock) */
        if (r->target_ep.kind == EP_MUX) {
            if (!mux_tunnel_ready(ctx)) {
                ctx->stats.connect_errors++;
                close(cfd);
                continue;
            }
            mux_stream_t *st = calloc(1, sizeof(*st));
            if (!st) {
                close(cfd);
                continue;
            }
            st->id = ctx->mux.next_stream_id;
            ctx->mux.next_stream_id += 2;
            st->local_fd = cfd;
            st->route_idx = route_idx;
            st->export_idx = -1;
            st->send_win = ORB_MUX_INIT_WIN;

            const char *svc = r->target_ep.host_or_path;
            uint32_t slen = (uint32_t)strlen(svc);
            if (mux_send_frame(ctx, MUX_FRAME_OPEN, st->id, svc, slen, slen) < 0) {
                close(cfd);
                free(st);
                continue;
            }
            r->active_conns++;
            mux_insert_stream(ctx, st);
            fd_register(ctx, cfd, FD_MUX_STREAM_LOCAL, st, -1);
            mux_handle_stream_local_io(ctx, st, ORB_POLL_READ);
            continue;
        }

        /* Mode 3: Direct zero-copy route */
        bool in_prog = false;
        int ufd = start_connect(&r->target_ep, &in_prog);
        if (ufd < 0) {
            ctx->stats.connect_errors++;
            close(cfd);
            continue;
        }
        direct_conn_t *c = calloc(1, sizeof(*c));
        if (!c) {
            close(cfd);
            close(ufd);
            continue;
        }
        c->cfd = cfd;
        c->ufd = ufd;
        c->route_idx = route_idx;
        c->u_connecting = in_prog;
        direct_dir_init(&c->c2u);
        direct_dir_init(&c->u2c);

        c->next = ctx->direct_head;
        if (ctx->direct_head) ctx->direct_head->prev = c;
        ctx->direct_head = c;

        r->active_conns++;
        ctx->stats.total_conns++;
        ctx->stats.active_conns++;

        fd_register(ctx, cfd, FD_DIRECT_CLIENT, c, route_idx);
        fd_register(ctx, ufd, FD_DIRECT_UPSTREAM, c, route_idx);
        direct_update_poll(ctx, c);
    }
}

static void route_handle_udp_read(proxy_ctx_t *ctx, int route_idx) {
    if (route_idx < 0 || (size_t)route_idx >= ctx->route_count) return;
    route_t *r = &ctx->routes[route_idx];
    if (r->listen_fd < 0 || r->target_ep.kind != EP_MUX) return;

    uint64_t tnow = now_ms();
    for (int iter = 0; iter < 64; iter++) {
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(r->listen_fd, ctx->scratch_buf, 65535, 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
        }
        if (!mux_tunnel_ready(ctx)) {
            ctx->stats.connect_errors++;
            continue;
        }
        mux_stream_t *st = udp_peer_find(ctx, route_idx, &peer);
        if (!st) {
            st = calloc(1, sizeof(*st));
            if (!st) continue;
            st->id = ctx->mux.next_stream_id;
            ctx->mux.next_stream_id += 2;
            st->local_fd = -1;
            st->route_idx = route_idx;
            st->export_idx = -1;
            st->is_udp = true;
            st->udp_host_side = true;
            st->udp_peer = peer;
            st->udp_peer_len = peer_len;
            st->udp_last_ms = tnow;
            st->send_win = ORB_MUX_INIT_WIN;

            const char *svc = r->target_ep.host_or_path;
            uint32_t slen = (uint32_t)strlen(svc);
            if (mux_send_frame_ex(ctx, MUX_FRAME_OPEN, MUX_FLAG_UDP, st->id, svc, slen, slen) < 0) {
                free(st);
                continue;
            }
            r->total_conns++;
            r->active_conns++;
            mux_insert_stream(ctx, st);
            udp_peer_insert(ctx, st);
        } else {
            st->udp_last_ms = tnow;
        }

        if (st->send_win < (uint32_t)n) {
            /* Best-effort UDP drop when peer window is saturated */
            continue;
        }
        if (mux_send_frame_ex(ctx, MUX_FRAME_DATA, MUX_FLAG_UDP, st->id,
                              ctx->scratch_buf, (uint32_t)n, (uint32_t)n) == 0) {
            uint32_t consumed = (n > 0) ? (uint32_t)n : 1;
            if (consumed <= st->send_win) st->send_win -= consumed;
            else st->send_win = 0;
            ctx->stats.total_bytes += (uint64_t)n;
            ctx->stats.mux_bytes += (uint64_t)n;
            r->bytes_c2u += (uint64_t)n;
        }
    }
}

static void udp_gc_idle_streams(proxy_ctx_t *ctx, uint64_t tnow) {
    if (tnow - ctx->mux.last_udp_gc_ms < 10000ULL) return;
    ctx->mux.last_udp_gc_ms = tnow;
    mux_stream_t *st = ctx->mux.stream_head;
    while (st) {
        mux_stream_t *nxt = st->list_next;
        if (st->is_udp && tnow - st->udp_last_ms > UDP_IDLE_TIMEOUT_MS) {
            mux_destroy_stream(ctx, st, true);
        }
        st = nxt;
    }
}

static int proxy_add_route_dynamic(proxy_ctx_t *ctx, const char *spec, char *err, size_t err_sz) {
    proxy_config_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (parse_spec_line(spec, &tmp) < 0 || tmp.route_count != 1) {
        snprintf(err, err_sz, "err invalid route spec\n");
        return -1;
    }
    route_t *nr = &tmp.routes[0];
    /* Idempotent check */
    for (size_t i = 0; i < ctx->route_count; i++) {
        if (ctx->routes[i].listen_fd >= 0 &&
            strcmp(ctx->routes[i].listen_ep.raw, nr->listen_ep.raw) == 0) {
            snprintf(err, err_sz, "ok exists\n");
            return 0;
        }
    }
    /* Find reusable slot or append */
    int slot = -1;
    for (size_t i = 0; i < ctx->route_count; i++) {
        if (ctx->routes[i].listen_fd < 0) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        if (ctx->route_count >= ORB_MAX_ROUTES) {
            snprintf(err, err_sz, "err max routes reached\n");
            return -1;
        }
        slot = (int)ctx->route_count;
    }

    int lfd = create_listener(&nr->listen_ep);
    if (lfd < 0) {
        snprintf(err, err_sz, "err bind failed (%s)\n", strerror(errno));
        return -1;
    }
    nr->listen_fd = lfd;
    ctx->routes[slot] = *nr;
    if ((size_t)slot == ctx->route_count) ctx->route_count++;

    fd_role_t role = (nr->listen_ep.kind == EP_UDP) ? FD_UDP_LISTENER : FD_ROUTE_LISTENER;
    fd_register(ctx, lfd, role, NULL, slot);
    (void)poller_set(ctx->poller, lfd, ORB_POLL_READ);
    log_info("route[dyn-%d]: %s -> %s", slot, nr->listen_ep.raw, nr->target_ep.raw);
    snprintf(err, err_sz, "ok\n");
    return 0;
}

static int proxy_del_route_dynamic(proxy_ctx_t *ctx, const char *listen_uri, char *err, size_t err_sz) {
    for (size_t i = 0; i < ctx->route_count; i++) {
        if (ctx->routes[i].listen_fd >= 0 &&
            strcmp(ctx->routes[i].listen_ep.raw, listen_uri) == 0) {
            /* Detach any active streams referencing this slot so closing/reusing slot is safe */
            mux_stream_t *st = ctx->mux.stream_head;
            while (st) {
                mux_stream_t *nxt = st->list_next;
                if (st->route_idx == (int)i) {
                    if (st->udp_host_side) {
                        mux_destroy_stream(ctx, st, true);
                    } else {
                        st->route_idx = -1;
                    }
                }
                st = nxt;
            }
            fd_unregister(ctx, ctx->routes[i].listen_fd);
            close(ctx->routes[i].listen_fd);
            cleanup_listener_ep(&ctx->routes[i].listen_ep);
            log_info("route[dyn-%zu]: removed %s", i, ctx->routes[i].listen_ep.raw);
            memset(&ctx->routes[i], 0, sizeof(ctx->routes[i]));
            ctx->routes[i].listen_fd = -1;
            snprintf(err, err_sz, "ok\n");
            return 0;
        }
    }
    snprintf(err, err_sz, "ok not_found\n");
    return 0;
}

/* ---------- Control & Metrics Unix Socket ---------- */

int proxy_format_stats(const proxy_ctx_t *ctx, char *buf, size_t cap) {
    const char *pname = poller_backend_name(ctx->poller);
    char platform[64];
#if defined(__linux__)
    snprintf(platform, sizeof(platform), "linux-%s", pname);
#else
    snprintf(platform, sizeof(platform), "macos-%s", pname);
#endif
    return snprintf(buf, cap,
        "{"
        "\"engine\":\"orb-sockd\","
        "\"platform\":\"%s\","
        "\"poller\":\"%s\","
        "\"mux_transport\":\"%s\","
        "\"dax_verified\":%s,"
        "\"mux_connected\":%s,"
        "\"routes\":%zu,"
        "\"exports\":%zu,"
        "\"total_conns\":%llu,"
        "\"active_conns\":%llu,"
        "\"total_mux_streams\":%llu,"
        "\"active_mux_streams\":%llu,"
        "\"fdpass_handoffs\":%llu,"
        "\"total_bytes\":%llu,"
        "\"splice_bytes\":%llu,"
        "\"mux_bytes\":%llu,"
        "\"buffered_bytes\":%llu,"
        "\"connect_errors\":%llu"
        "}\n",
        platform,
        pname,
        !ctx->mux.enabled ? "none" : (ctx->mux.use_dax ? "dax-shm-ring" : (ctx->mux.use_shm ? "shm-double-ring" : "tcp-orbmux-v2")),
        ctx->mux.dax_verified ? "true" : "false",
        mux_tunnel_ready(ctx) ? "true" : "false",
        ctx->route_count,
        ctx->export_count,
        (unsigned long long)ctx->stats.total_conns,
        (unsigned long long)ctx->stats.active_conns,
        (unsigned long long)ctx->stats.total_mux_streams,
        (unsigned long long)ctx->stats.active_mux_streams,
        (unsigned long long)ctx->stats.fdpass_handoffs,
        (unsigned long long)ctx->stats.total_bytes,
        (unsigned long long)ctx->stats.splice_bytes,
        (unsigned long long)ctx->stats.mux_bytes,
        (unsigned long long)ctx->stats.buffered_bytes,
        (unsigned long long)ctx->stats.connect_errors);
}

static void ctl_handle_accept(proxy_ctx_t *ctx) {
    for (;;) {
        int fd = accept(ctx->ctl_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
        }
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0 && (fl & O_NONBLOCK)) {
            (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
        }
        char req[512] = {0};
        struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ssize_t n = read(fd, req, sizeof(req) - 1);
        while (n > 0 && (req[n - 1] == '\n' || req[n - 1] == '\r' || req[n - 1] == ' ')) {
            req[--n] = '\0';
        }
        char resp[4096];
        int rlen = 0;
        if (n > 0 && strncmp(req, "ping", 4) == 0) {
            rlen = snprintf(resp, sizeof(resp), "pong\n");
        } else if (n > 4 && strncmp(req, "add ", 4) == 0) {
            (void)proxy_add_route_dynamic(ctx, req + 4, resp, sizeof(resp));
            rlen = (int)strlen(resp);
        } else if (n > 4 && strncmp(req, "del ", 4) == 0) {
            (void)proxy_del_route_dynamic(ctx, req + 4, resp, sizeof(resp));
            rlen = (int)strlen(resp);
        } else if (n > 0 && strncmp(req, "routes", 6) == 0) {
            for (size_t i = 0; i < ctx->route_count && (size_t)rlen < sizeof(resp) - 256; i++) {
                if (ctx->routes[i].listen_fd < 0) continue;
                rlen += snprintf(resp + rlen, sizeof(resp) - (size_t)rlen,
                                 "%s: %s -> %s (conns=%llu active=%llu)\n",
                                 ctx->routes[i].name,
                                 ctx->routes[i].listen_ep.raw,
                                 ctx->routes[i].target_ep.raw,
                                 (unsigned long long)ctx->routes[i].total_conns,
                                 (unsigned long long)ctx->routes[i].active_conns);
            }
            for (size_t i = 0; i < ctx->export_count && (size_t)rlen < sizeof(resp) - 256; i++) {
                rlen += snprintf(resp + rlen, sizeof(resp) - (size_t)rlen,
                                 "export:%s -> %s (streams=%llu active=%llu)\n",
                                 ctx->exports[i].service,
                                 ctx->exports[i].target_ep.raw,
                                 (unsigned long long)ctx->exports[i].total_streams,
                                 (unsigned long long)ctx->exports[i].active_streams);
            }
        } else {
            rlen = proxy_format_stats(ctx, resp, sizeof(resp));
        }
        if (rlen > 0) (void)write_nosig(fd, resp, (size_t)rlen);
        close(fd);
    }
}

/* ---------- Public Lifecycle API ---------- */

static int ensure_mux_stream_buffers(proxy_ctx_t *ctx) {
    if (ctx->mux.use_shm) return 0;
    if (!ctx->mux.rx_buf) {
        void *mem = NULL;
        if (posix_memalign(&mem, 4096, ORB_MUX_RX_CAP) != 0) return -1;
        ctx->mux.rx_buf = (uint8_t *)mem;
        ctx->mux.rx_cap = ORB_MUX_RX_CAP;
    }
    if (!ctx->mux.tx_ring) {
        ctx->mux.tx_ring = ring_acquire(&ctx->ring_pool, &ctx->ring_pool_count, ORB_MUX_TX_CAP);
        if (!ctx->mux.tx_ring) return -1;
    }
#if defined(__linux__)
    if (ctx->mux.egress_pipe[0] < 0) {
        if (pipe2(ctx->mux.egress_pipe, O_NONBLOCK | O_CLOEXEC) == 0) {
            (void)fcntl(ctx->mux.egress_pipe[1], F_SETPIPE_SZ, ORB_PIPE_TARGET_SZ);
        }
    }
#endif
    return 0;
}

proxy_ctx_t *proxy_create(const char *control_sock_path) {
    return proxy_create_with_poller(control_sock_path, NULL);
}

const char *proxy_poller_name(const proxy_ctx_t *ctx) {
    return ctx ? poller_backend_name(ctx->poller) : "unknown";
}

proxy_ctx_t *proxy_create_with_poller(const char *control_sock_path, const char *poller_backend) {
    proxy_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    ctx->poller = poller_create_backend(poller_backend);
    if (!ctx->poller) {
        free(ctx);
        return NULL;
    }

    void *mem = NULL;
    if (posix_memalign(&mem, 4096, ORB_RING_CAP + ORBMUX_HDR_SIZE + 64) != 0) {
        poller_destroy(ctx->poller);
        free(ctx);
        return NULL;
    }
    ctx->scratch_buf = (uint8_t *)mem;

    ctx->mux.listen_fd = -1;
    ctx->mux.tunnel_fd = -1;
    ctx->mux.reconnect_backoff_ms = 100;
#if defined(__linux__)
    ctx->mux.egress_pipe[0] = ctx->mux.egress_pipe[1] = -1;
#endif

    ctx->ctl_fd = -1;
    if (control_sock_path && control_sock_path[0] != '\0') {
        endpoint_t ctl_ep;
        char uri[ORB_MAX_URI];
        snprintf(uri, sizeof(uri), "unix://%s?mode=0660", control_sock_path);
        if (parse_endpoint(uri, &ctl_ep) == 0) {
            ctx->ctl_fd = create_listener(&ctl_ep);
            if (ctx->ctl_fd >= 0) {
                strncpy(ctx->ctl_path, control_sock_path, sizeof(ctx->ctl_path) - 1);
                fd_register(ctx, ctx->ctl_fd, FD_CTL_LISTENER, NULL, -1);
                (void)poller_set(ctx->poller, ctx->ctl_fd, ORB_POLL_READ);
                log_info("control socket listening at %s", ctx->ctl_path);
            }
        }
    }

    return ctx;
}

void proxy_destroy(proxy_ctx_t *ctx) {
    if (!ctx) return;

    while (ctx->direct_head) {
        direct_destroy(ctx, ctx->direct_head);
    }
    mux_close_tunnel(ctx);
    if (ctx->mux.listen_fd >= 0) {
        fd_unregister(ctx, ctx->mux.listen_fd);
        close(ctx->mux.listen_fd);
        cleanup_listener_ep(&ctx->mux.ep);
    }
    for (size_t i = 0; i < ctx->route_count; i++) {
        if (ctx->routes[i].listen_fd >= 0) {
            fd_unregister(ctx, ctx->routes[i].listen_fd);
            close(ctx->routes[i].listen_fd);
            cleanup_listener_ep(&ctx->routes[i].listen_ep);
        }
    }
    if (ctx->ctl_fd >= 0) {
        fd_unregister(ctx, ctx->ctl_fd);
        close(ctx->ctl_fd);
        if (ctx->ctl_path[0]) (void)unlink(ctx->ctl_path);
    }
#if defined(__linux__)
    if (ctx->mux.egress_pipe[0] >= 0) close(ctx->mux.egress_pipe[0]);
    if (ctx->mux.egress_pipe[1] >= 0) close(ctx->mux.egress_pipe[1]);
#endif
    if (ctx->mux.tx_ring) {
        free(ctx->mux.tx_ring->data);
        free(ctx->mux.tx_ring);
    }
    free(ctx->mux.rx_buf);
    ring_pool_free(&ctx->ring_pool);
    free(ctx->scratch_buf);
    free(ctx->fd_map);
    poller_destroy(ctx->poller);
    free(ctx);
}

static int parse_mux_uri(const char *uri, endpoint_t *ep_out, bool *use_shm, bool *use_dax,
                         char *dax_path, size_t dax_cap) {
    *use_shm = false;
    *use_dax = false;
    dax_path[0] = '\0';
    if (strncmp(uri, "dax://", 6) == 0) {
        const char *p = uri + 6;
        const char *at = strchr(p, '@');
        if (!at || at == p || at[1] == '\0') {
            log_err("dax:// mux URI must be dax://<shared_file>@<doorbell_uri>: %s", uri);
            return -1;
        }
        size_t plen = (size_t)(at - p);
        if (plen >= dax_cap) return -1;
        memcpy(dax_path, p, plen);
        dax_path[plen] = '\0';
        if (parse_endpoint(at + 1, ep_out) < 0 ||
            ep_out->kind == EP_MUX || ep_out->kind == EP_FDPASS || ep_out->kind == EP_SHM) {
            log_err("invalid doorbell URI in dax:// endpoint: %s", at + 1);
            return -1;
        }
        *use_shm = true;
        *use_dax = true;
        return 0;
    }
    if (parse_endpoint(uri, ep_out) < 0 ||
        ep_out->kind == EP_MUX || ep_out->kind == EP_FDPASS) {
        return -1;
    }
    *use_shm = (ep_out->kind == EP_SHM);
    return 0;
}

static bool verify_dax_mount(const char *path) {
#if defined(__linux__)
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) {
        log_info("WARNING: cannot read /proc/self/mountinfo to verify virtio-fs -o dax for %s", path);
        return false;
    }
    char line[1024];
    size_t best_len = 0;
    char best_mp[256] = {0};
    char best_fstype[64] = {0};
    char best_super_opts[256] = {0};

    while (fgets(line, sizeof(line), f)) {
        /* mountinfo fields: id parent major:minor root mount_point opts ... - fstype source super_opts */
        char *sep = strstr(line, " - ");
        if (!sep) continue;
        *sep = '\0';
        char *after = sep + 3;

        /* Extract 5th whitespace-separated token (mount_point) before " - " */
        char *tok = line;
        char *mp = NULL;
        for (int fld = 0; fld < 5; fld++) {
            while (*tok == ' ') tok++;
            char *sp = strchr(tok, ' ');
            if (fld == 4) {
                mp = tok;
                if (sp) *sp = '\0';
                break;
            }
            if (!sp) break;
            tok = sp + 1;
        }
        if (!mp) continue;

        size_t mplen = strlen(mp);
        bool match = false;
        if (mplen == 1 && mp[0] == '/') {
            match = (path[0] == '/');
        } else if (strncmp(path, mp, mplen) == 0 && (path[mplen] == '/' || path[mplen] == '\0')) {
            match = true;
        }
        if (!match || mplen < best_len) continue;

        char fstype[64] = {0}, src[128] = {0}, sopts[256] = {0};
        if (sscanf(after, "%63s %127s %255s", fstype, src, sopts) >= 1) {
            best_len = mplen;
            snprintf(best_mp, sizeof(best_mp), "%s", mp);
            snprintf(best_fstype, sizeof(best_fstype), "%s", fstype);
            snprintf(best_super_opts, sizeof(best_super_opts), "%s", sopts);
        }
    }
    fclose(f);

    if (strcmp(best_fstype, "virtiofs") == 0) {
        /* Check for ",dax" or "dax," or exact "dax" or "dax=" in super_opts */
        bool has_dax = (strcmp(best_super_opts, "dax") == 0 ||
                        strncmp(best_super_opts, "dax,", 4) == 0 ||
                        strncmp(best_super_opts, "dax=", 4) == 0 ||
                        strstr(best_super_opts, ",dax,") != NULL ||
                        strstr(best_super_opts, ",dax=") != NULL ||
                        (strlen(best_super_opts) >= 4 &&
                         strcmp(best_super_opts + strlen(best_super_opts) - 4, ",dax") == 0));
        if (has_dax) {
            log_info("DAX verified: %s is on virtiofs (%s) with -o dax", path, best_mp);
            return true;
        }
        log_err("WARNING: DAX path %s is on virtiofs (%s) WITHOUT '-o dax' (opts=%s) — cross-VM zero-copy SHM is NOT active!",
                path, best_mp, best_super_opts);
        return false;
    }

    log_info("WARNING: DAX path %s is on '%s' (%s), not virtiofs -o dax — OK for same-host testing, NOT cross-VM zero-copy SHM",
             path, best_fstype[0] ? best_fstype : "unknown", best_mp[0] ? best_mp : "?");
    return false;
#else
    (void)path;
    /* On macOS host, the shared file is regular host filesystem mapped by krunkit --device virtio-fs,...,shmSize=... */
    return true;
#endif
}

static void warn_if_no_dax(proxy_ctx_t *ctx) {
    if (ctx->mux.use_dax) {
        ctx->mux.dax_verified = verify_dax_mount(ctx->mux.dax_path);
    } else if (!ctx->mux.use_shm) {
        log_info("WARNING: ORBMUX v2 running WITHOUT DAX SHM (using stream socket %s) — higher latency and VM-exits than dax://",
                 ctx->mux.ep.raw);
    }
}

int proxy_configure_mux_listen(proxy_ctx_t *ctx, const char *uri) {
    if (parse_mux_uri(uri, &ctx->mux.ep, &ctx->mux.use_shm, &ctx->mux.use_dax,
                      ctx->mux.dax_path, sizeof(ctx->mux.dax_path)) < 0) {
        log_err("invalid --mux-listen endpoint: %s", uri);
        return -1;
    }
    if (ensure_mux_stream_buffers(ctx) < 0) return -1;

    int fd = create_listener(&ctx->mux.ep);
    if (fd < 0) return -1;
    ctx->mux.enabled = true;
    ctx->mux.is_server = true;
    ctx->mux.listen_fd = fd;
    fd_register(ctx, fd, FD_MUX_LISTENER, NULL, -1);
    (void)poller_set(ctx->poller, fd, ORB_POLL_READ);
    log_info("ORBMUX v2 %s tunnel listening on %s",
             ctx->mux.use_dax ? "DAX-SHM" : (ctx->mux.use_shm ? "SHM-ring" : "stream"),
             ctx->mux.ep.raw);
    warn_if_no_dax(ctx);
    return 0;
}

int proxy_configure_mux_connect(proxy_ctx_t *ctx, const char *uri) {
    if (parse_mux_uri(uri, &ctx->mux.ep, &ctx->mux.use_shm, &ctx->mux.use_dax,
                      ctx->mux.dax_path, sizeof(ctx->mux.dax_path)) < 0) {
        log_err("invalid --mux-connect endpoint: %s", uri);
        return -1;
    }
    if (ensure_mux_stream_buffers(ctx) < 0) return -1;

    ctx->mux.enabled = true;
    ctx->mux.is_server = false;
    ctx->mux.next_reconnect_ms = 0;
    warn_if_no_dax(ctx);
    mux_try_connect(ctx);
    return 0;
}

int proxy_apply_config(proxy_ctx_t *ctx, const proxy_config_t *cfg) {
    ctx->export_count = cfg->export_count;
    for (size_t i = 0; i < cfg->export_count; i++) {
        ctx->exports[i] = cfg->exports[i];
        log_info("export:%s -> %s", ctx->exports[i].service, ctx->exports[i].target_ep.raw);
    }

    for (direct_conn_t *c = ctx->direct_head; c != NULL; c = c->next) {
        c->route_idx = -1;
    }
    for (mux_stream_t *st = ctx->mux.stream_head; st != NULL; st = st->list_next) {
        st->route_idx = -1;
        st->export_idx = -1;
    }

    route_t new_routes[ORB_MAX_ROUTES];
    bool old_reused[ORB_MAX_ROUTES];
    memset(old_reused, 0, sizeof(old_reused));

    for (size_t i = 0; i < cfg->route_count; i++) {
        new_routes[i] = cfg->routes[i];
        new_routes[i].listen_fd = -1;

        for (size_t j = 0; j < ctx->route_count; j++) {
            if (!old_reused[j] && ctx->routes[j].listen_fd >= 0 &&
                strcmp(ctx->routes[j].listen_ep.raw, new_routes[i].listen_ep.raw) == 0) {
                new_routes[i].listen_fd = ctx->routes[j].listen_fd;
                new_routes[i].total_conns = ctx->routes[j].total_conns;
                old_reused[j] = true;
                break;
            }
        }
        if (new_routes[i].listen_fd < 0) {
            int lfd = create_listener(&new_routes[i].listen_ep);
            if (lfd < 0) {
                for (size_t k = 0; k < i; k++) {
                    bool was_old = false;
                    for (size_t j = 0; j < ctx->route_count; j++) {
                        if (ctx->routes[j].listen_fd == new_routes[k].listen_fd) was_old = true;
                    }
                    if (!was_old && new_routes[k].listen_fd >= 0) {
                        close(new_routes[k].listen_fd);
                        cleanup_listener_ep(&new_routes[k].listen_ep);
                    }
                }
                return -1;
            }
            new_routes[i].listen_fd = lfd;
        }
    }

    for (size_t j = 0; j < ctx->route_count; j++) {
        if (!old_reused[j] && ctx->routes[j].listen_fd >= 0) {
            fd_unregister(ctx, ctx->routes[j].listen_fd);
            close(ctx->routes[j].listen_fd);
            cleanup_listener_ep(&ctx->routes[j].listen_ep);
        }
    }

    ctx->route_count = cfg->route_count;
    for (size_t i = 0; i < ctx->route_count; i++) {
        ctx->routes[i] = new_routes[i];
        fd_role_t role = (ctx->routes[i].listen_ep.kind == EP_UDP) ? FD_UDP_LISTENER : FD_ROUTE_LISTENER;
        fd_register(ctx, ctx->routes[i].listen_fd, role, NULL, (int)i);
        (void)poller_set(ctx->poller, ctx->routes[i].listen_fd, ORB_POLL_READ);
        log_info("route[%s]: %s -> %s",
                 ctx->routes[i].name,
                 ctx->routes[i].listen_ep.raw,
                 ctx->routes[i].target_ep.raw);
    }
    return 0;
}

void proxy_request_stop(proxy_ctx_t *ctx) {
    if (ctx) ctx->stop_flag = 1;
}

void proxy_request_reload(proxy_ctx_t *ctx) {
    if (ctx) ctx->reload_flag = 1;
}

void proxy_dump_stats(const proxy_ctx_t *ctx) {
    char buf[1024];
    (void)proxy_format_stats(ctx, buf, sizeof(buf));
    fprintf(stderr, "[orb-sockd] stats: %s", buf);
}

int proxy_run(proxy_ctx_t *ctx) {
    poll_event_t events[ORB_MAX_EVENTS];

    while (!ctx->stop_flag) {
        if (ctx->reload_flag) {
            ctx->reload_flag = 0;
            return 1;
        }

        int timeout_ms = 500;
        if (ctx->mux.enabled && !ctx->mux.is_server && ctx->mux.tunnel_fd < 0) {
            uint64_t t = now_ms();
            if (t >= ctx->mux.next_reconnect_ms) {
                mux_try_connect(ctx);
            } else {
                uint64_t rem = ctx->mux.next_reconnect_ms - t;
                timeout_ms = (rem < 200) ? (int)rem : 200;
            }
        }

        /* SHM mode: drain ring + short adaptive spin while streams active, then race-free sleep */
        if (ctx->mux.use_shm && ctx->mux.shm_ready) {
            if (ctx->mux.shm_tx_paused && !mux_tx_congested(ctx)) {
                ctx->mux.shm_tx_paused = false;
                mux_pause_or_resume_all_streams(ctx);
                timeout_ms = 0;
            }
            if (mux_shm_drain_rx(ctx)) {
                timeout_ms = 0; /* non-blocking poll to service local fds immediately */
            } else if (ctx->mux.stream_count > 0) {
                bool got = false;
                for (int sp = 0; sp < 64; sp++) {
                    size_t av = 0;
                    (void)orb_shm_read_acquire(&ctx->mux.shm, &av);
                    if (av >= ORBMUX_HDR_SIZE) {
                        mux_shm_drain_rx(ctx);
                        got = true;
                        break;
                    }
                    if (ctx->mux.shm_tx_paused && !mux_tx_congested(ctx)) {
                        ctx->mux.shm_tx_paused = false;
                        mux_pause_or_resume_all_streams(ctx);
                        got = true;
                        break;
                    }
                    orb_cpu_relax();
                }
                if (got) {
                    timeout_ms = 0;
                } else {
                    atomic_store_explicit(ctx->mux.shm.rx_self_sleeping, 1, memory_order_seq_cst);
                    size_t av = 0;
                    (void)orb_shm_read_acquire(&ctx->mux.shm, &av);
                    if (av >= ORBMUX_HDR_SIZE || (ctx->mux.shm_tx_paused && !mux_tx_congested(ctx))) {
                        atomic_store_explicit(ctx->mux.shm.rx_self_sleeping, 0, memory_order_release);
                        if (av >= ORBMUX_HDR_SIZE) mux_shm_drain_rx(ctx);
                        if (ctx->mux.shm_tx_paused && !mux_tx_congested(ctx)) {
                            ctx->mux.shm_tx_paused = false;
                            mux_pause_or_resume_all_streams(ctx);
                        }
                        timeout_ms = 0;
                    } else if (ctx->mux.shm_tx_paused) {
                        timeout_ms = 1;
                    }
                }
            } else {
                atomic_store_explicit(ctx->mux.shm.rx_self_sleeping, 1, memory_order_seq_cst);
                size_t av = 0;
                (void)orb_shm_read_acquire(&ctx->mux.shm, &av);
                if (av >= ORBMUX_HDR_SIZE) {
                    atomic_store_explicit(ctx->mux.shm.rx_self_sleeping, 0, memory_order_release);
                    mux_shm_drain_rx(ctx);
                    timeout_ms = 0;
                }
            }
        }

        int n = poller_wait(ctx->poller, events, ORB_MAX_EVENTS, timeout_ms);
        if (ctx->mux.use_shm && ctx->mux.shm_ready) {
            atomic_store_explicit(ctx->mux.shm.rx_self_sleeping, 0, memory_order_release);
        }
        if (n < 0) {
            log_err("poller_wait failed: %s", strerror(errno));
            return -1;
        }

        for (int i = 0; i < n; i++) {
            int fd = events[i].fd;
            uint32_t ev = events[i].events;
            if (fd < 0 || (size_t)fd >= ctx->fd_map_cap) continue;
            fd_slot_t slot = ctx->fd_map[fd];

            switch (slot.role) {
            case FD_ROUTE_LISTENER:
                route_handle_accept(ctx, slot.idx);
                break;
            case FD_UDP_LISTENER:
                route_handle_udp_read(ctx, slot.idx);
                break;
            case FD_DIRECT_CLIENT:
                direct_handle_io(ctx, (direct_conn_t *)slot.ptr, true, ev);
                break;
            case FD_DIRECT_UPSTREAM:
                direct_handle_io(ctx, (direct_conn_t *)slot.ptr, false, ev);
                break;
            case FD_MUX_LISTENER:
                mux_handle_accept(ctx);
                break;
            case FD_MUX_TUNNEL:
                mux_handle_tunnel_io(ctx, ev);
                break;
            case FD_MUX_STREAM_LOCAL:
                mux_handle_stream_local_io(ctx, (mux_stream_t *)slot.ptr, ev);
                break;
            case FD_FDPASS_PENDING:
                fdpass_finish(ctx, (fdpass_conn_t *)slot.ptr);
                break;
            case FD_FDPASS_SENT:
                fdpass_close_sent(ctx, (fdpass_conn_t *)slot.ptr);
                break;
            case FD_CTL_LISTENER:
                ctl_handle_accept(ctx);
                break;
            case FD_NONE:
            default:
                break;
            }
        }

        if (ctx->mux.use_shm && ctx->mux.shm_ready) {
            (void)mux_shm_drain_rx(ctx);
        }
        if (ctx->mux.stream_count > 0) {
            udp_gc_idle_streams(ctx, now_ms());
        }
    }
    return 0;
}
