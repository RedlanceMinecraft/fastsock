#if defined(__linux__)

#include "poller.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

struct poller {
    const poller_ops_t *ops;
    void *impl;
};

poller_t *poller_create_backend(const char *backend) {
    const char *req = backend;
    if (!req || req[0] == '\0') {
        req = getenv("ORB_POLLER");
    }
    if (!req || req[0] == '\0') {
        req = "auto";
    }

    const poller_ops_t *ops = NULL;
    void *impl = NULL;

    if (strcmp(req, "auto") == 0) {
        impl = g_poller_iouring_ops.create();
        if (impl) {
            ops = &g_poller_iouring_ops;
        } else {
            impl = g_poller_epoll_ops.create();
            if (impl) ops = &g_poller_epoll_ops;
        }
    } else if (strcmp(req, "io_uring") == 0 || strcmp(req, "iouring") == 0) {
        impl = g_poller_iouring_ops.create();
        if (impl) ops = &g_poller_iouring_ops;
    } else if (strcmp(req, "epoll") == 0) {
        impl = g_poller_epoll_ops.create();
        if (impl) ops = &g_poller_epoll_ops;
    } else {
        errno = EINVAL;
        return NULL;
    }

    if (!impl || !ops) return NULL;
    poller_t *p = calloc(1, sizeof(*p));
    if (!p) {
        ops->destroy(impl);
        return NULL;
    }
    p->ops = ops;
    p->impl = impl;
    return p;
}

poller_t *poller_create(void) {
    return poller_create_backend(NULL);
}

const char *poller_backend_name(const poller_t *p) {
    return (p && p->ops) ? p->ops->name : "unknown";
}

void poller_destroy(poller_t *p) {
    if (!p) return;
    if (p->ops && p->impl) p->ops->destroy(p->impl);
    free(p);
}

int poller_set(poller_t *p, int fd, uint32_t mask) {
    return p->ops->set(p->impl, fd, mask);
}

void poller_del(poller_t *p, int fd) {
    p->ops->del(p->impl, fd);
}

int poller_wait(poller_t *p, poll_event_t *events, int max_events, int timeout_ms) {
    return p->ops->wait(p->impl, events, max_events, timeout_ms);
}

#endif
