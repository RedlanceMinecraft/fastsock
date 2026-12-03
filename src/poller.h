#ifndef ORB_SOCKD_POLLER_H
#define ORB_SOCKD_POLLER_H

#include <stdint.h>

#define ORB_POLL_NONE   0u
#define ORB_POLL_READ   (1u << 0)
#define ORB_POLL_WRITE  (1u << 1)
#define ORB_POLL_ERR    (1u << 2)
#define ORB_POLL_EOF    (1u << 3)

typedef struct {
    int fd;
    uint32_t events;
} poll_event_t;

typedef struct poller poller_t;

poller_t *poller_create(void);
poller_t *poller_create_backend(const char *backend);
const char *poller_backend_name(const poller_t *p);
void poller_destroy(poller_t *p);
int poller_set(poller_t *p, int fd, uint32_t mask);
void poller_del(poller_t *p, int fd);
int poller_wait(poller_t *p, poll_event_t *events, int max_events, int timeout_ms);

#if defined(__linux__)
typedef struct {
    const char *name;
    void *(*create)(void);
    void (*destroy)(void *impl);
    int (*set)(void *impl, int fd, uint32_t mask);
    void (*del)(void *impl, int fd);
    int (*wait)(void *impl, poll_event_t *events, int max_events, int timeout_ms);
} poller_ops_t;

extern const poller_ops_t g_poller_epoll_ops;
extern const poller_ops_t g_poller_iouring_ops;
#endif

#endif /* ORB_SOCKD_POLLER_H */
