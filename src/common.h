#ifndef ORB_SOCKD_COMMON_H
#define ORB_SOCKD_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

#if defined(__linux__)
#include <linux/vm_sockets.h>
#endif

#define ORB_MAX_ROUTES        1024
#define ORB_MAX_EXPORTS       256
#define ORB_MAX_URI           256
#define ORB_MAX_SVC_NAME      64
#define ORB_RING_CAP          (256 * 1024)       /* 256 KiB scratch / direct buffer */
#define ORB_STREAM_RING_CAP   (16 * 1024)        /* 16 KiB lazy per-stream overflow buffer */
#define ORB_RING_POOL_MAX     16                 /* tiny slab cap (<= 256 KiB cached) */
#define ORB_PIPE_TARGET_SZ    (1024 * 1024)      /* 1 MiB Linux splice pipe */
#define ORB_MUX_INIT_WIN      (256 * 1024)       /* 256 KiB per-stream mux window (no bufferbloat) */
#define ORB_MUX_WIN_REFILL    (64 * 1024)        /* send WINDOW update every 64 KiB */
#define ORB_MUX_MAX_FRAME     (64 * 1024)        /* 64 KiB max DATA frame payload (low HoL latency) */
#define ORB_MUX_RX_CAP        (1024 * 1024)      /* 1 MiB mux tunnel ingress buffer */
#define ORB_MUX_TX_CAP        (1024 * 1024)      /* 1 MiB mux tunnel egress ring */
#define ORB_MUX_TX_MAX_CAP    (4 * 1024 * 1024)  /* 4 MiB max control-frame burst cap */
#define ORB_MUX_TX_PAUSE_AT   (256 * 1024)       /* pause DATA reads at 256 KiB queued */
#define ORB_LISTEN_BACKLOG    4096
#define ORB_MAX_EVENTS        1024

typedef enum {
    EP_NONE = 0,
    EP_UNIX,
    EP_TCP,
    EP_UDP,
    EP_VSOCK,
    EP_MUX,      /* mux://<service_name> */
    EP_FDPASS,   /* fdpass:///path/to/broker.sock (SCM_RIGHTS zero-hop handoff) */
    EP_SHM       /* shm:///path/to/doorbell.sock (double-mapped lock-free SHM tunnel) */
} ep_kind_t;

typedef struct {
    ep_kind_t kind;
    char raw[ORB_MAX_URI];
    char host_or_path[ORB_MAX_URI];
    uint16_t port;
    bool wildcard_port;
    uint32_t vsock_cid;
    uint32_t vsock_port;
    mode_t unix_mode;
    bool unix_abstract;
} endpoint_t;

typedef struct {
    char name[ORB_MAX_SVC_NAME];
    endpoint_t listen_ep;
    endpoint_t target_ep;
    int listen_fd;
    uint64_t total_conns;
    uint64_t active_conns;
    uint64_t bytes_c2u;
    uint64_t bytes_u2c;
} route_t;

typedef struct {
    char service[ORB_MAX_SVC_NAME];
    endpoint_t target_ep;
    uint64_t total_streams;
    uint64_t active_streams;
} export_t;

typedef struct {
    uint64_t total_conns;
    uint64_t active_conns;
    uint64_t total_mux_streams;
    uint64_t active_mux_streams;
    uint64_t fdpass_handoffs;
    uint64_t total_bytes;
    uint64_t splice_bytes;
    uint64_t mux_bytes;
    uint64_t buffered_bytes;
    uint64_t connect_errors;
} proxy_stats_t;

/* Fixed-size circular buffer (allocated from slab pool) */
typedef struct ring_buf {
    uint8_t *data;
    size_t cap;
    size_t head;  /* read index */
    size_t tail;  /* write index */
    size_t len;
    struct ring_buf *pool_next;
} ring_buf_t;

typedef struct proxy_ctx proxy_ctx_t;

/* Logging */
extern bool g_verbose;
void log_info(const char *fmt, ...);
void log_err(const char *fmt, ...);
void log_dbg(const char *fmt, ...);

/* Endpoint parsing & socket helpers (src/addr.c) */
int parse_endpoint(const char *uri, endpoint_t *out);
int create_listener(const endpoint_t *ep);
int start_connect(const endpoint_t *ep, bool *in_progress);
int set_nonblock_cloexec(int fd);
void tune_stream_socket(int fd, ep_kind_t kind);
void tune_tunnel_socket(int fd, ep_kind_t kind);
void cleanup_listener_ep(const endpoint_t *ep);
int send_fd_scm_rights(int sock_fd, int fd_to_send);
int recv_fd_scm_rights(int sock_fd);

/* Config & CLI route/export parsing (src/config.c) */
typedef struct {
    route_t routes[ORB_MAX_ROUTES];
    size_t route_count;
    export_t exports[ORB_MAX_EXPORTS];
    size_t export_count;
} proxy_config_t;

int parse_spec_line(const char *spec, proxy_config_t *cfg);
int load_config_file(const char *path, proxy_config_t *cfg);

/* Engine lifecycle (src/engine.c) */
proxy_ctx_t *proxy_create(const char *control_sock_path);
proxy_ctx_t *proxy_create_with_poller(const char *control_sock_path, const char *poller_backend);
const char *proxy_poller_name(const proxy_ctx_t *ctx);
void proxy_destroy(proxy_ctx_t *ctx);
int proxy_configure_mux_listen(proxy_ctx_t *ctx, const char *uri);
int proxy_configure_mux_connect(proxy_ctx_t *ctx, const char *uri);
int proxy_apply_config(proxy_ctx_t *ctx, const proxy_config_t *cfg);
int proxy_run(proxy_ctx_t *ctx);
void proxy_request_stop(proxy_ctx_t *ctx);
void proxy_request_reload(proxy_ctx_t *ctx);
void proxy_dump_stats(const proxy_ctx_t *ctx);
int proxy_format_stats(const proxy_ctx_t *ctx, char *buf, size_t cap);

#endif /* ORB_SOCKD_COMMON_H */
