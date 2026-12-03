#if defined(__linux__)

#include "poller.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

typedef struct {
    int epfd;
    uint8_t *masks;
    size_t masks_cap;
    struct epoll_event *evbuf;
    int evbuf_cap;
} epoll_impl_t;

static int epoll_ensure_mask_cap(epoll_impl_t *p, int fd) {
    if (fd < 0) return -1;
    if ((size_t)fd < p->masks_cap) return 0;
    size_t new_cap = p->masks_cap ? p->masks_cap * 2 : 1024;
    while (new_cap <= (size_t)fd) new_cap *= 2;
    uint8_t *nm = realloc(p->masks, new_cap);
    if (!nm) return -1;
    memset(nm + p->masks_cap, 0, new_cap - p->masks_cap);
    p->masks = nm;
    p->masks_cap = new_cap;
    return 0;
}

static void *epoll_impl_create(void) {
    epoll_impl_t *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (p->epfd < 0) {
        free(p);
        return NULL;
    }
    p->evbuf_cap = 1024;
    p->evbuf = malloc((size_t)p->evbuf_cap * sizeof(struct epoll_event));
    if (!p->evbuf) {
        close(p->epfd);
        free(p);
        return NULL;
    }
    return p;
}

static void epoll_impl_destroy(void *vp) {
    epoll_impl_t *p = (epoll_impl_t *)vp;
    if (!p) return;
    if (p->epfd >= 0) close(p->epfd);
    free(p->masks);
    free(p->evbuf);
    free(p);
}

static int epoll_impl_set(void *vp, int fd, uint32_t mask) {
    epoll_impl_t *p = (epoll_impl_t *)vp;
    if (epoll_ensure_mask_cap(p, fd) < 0) return -1;
    uint8_t old = p->masks[fd];
    uint8_t want = (uint8_t)(mask & (ORB_POLL_READ | ORB_POLL_WRITE));
    if (old == want) return 0; /* 0-syscall fast path */

    if (want == 0) {
        (void)epoll_ctl(p->epfd, EPOLL_CTL_DEL, fd, NULL);
        p->masks[fd] = 0;
        return 0;
    }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.data.fd = fd;
    if (want & ORB_POLL_READ) ev.events |= EPOLLIN | EPOLLRDHUP;
    if (want & ORB_POLL_WRITE) ev.events |= EPOLLOUT;

    int op = (old == 0) ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
    if (epoll_ctl(p->epfd, op, fd, &ev) < 0) {
        if (op == EPOLL_CTL_MOD && errno == ENOENT) {
            if (epoll_ctl(p->epfd, EPOLL_CTL_ADD, fd, &ev) < 0) return -1;
        } else if (op == EPOLL_CTL_ADD && errno == EEXIST) {
            if (epoll_ctl(p->epfd, EPOLL_CTL_MOD, fd, &ev) < 0) return -1;
        } else {
            return -1;
        }
    }
    p->masks[fd] = want;
    return 0;
}

static void epoll_impl_del(void *vp, int fd) {
    epoll_impl_t *p = (epoll_impl_t *)vp;
    if (!p || fd < 0 || (size_t)fd >= p->masks_cap) return;
    if (p->masks[fd] == 0) return;
    (void)epoll_ctl(p->epfd, EPOLL_CTL_DEL, fd, NULL);
    p->masks[fd] = 0;
}

static int epoll_impl_wait(void *vp, poll_event_t *events, int max_events, int timeout_ms) {
    epoll_impl_t *p = (epoll_impl_t *)vp;
    if (max_events > p->evbuf_cap) {
        struct epoll_event *nb = realloc(p->evbuf, (size_t)max_events * sizeof(struct epoll_event));
        if (!nb) return -1;
        p->evbuf = nb;
        p->evbuf_cap = max_events;
    }
    int n = epoll_wait(p->epfd, p->evbuf, max_events, timeout_ms);
    if (n < 0) {
        if (errno == EINTR) return 0;
        return -1;
    }
    for (int i = 0; i < n; i++) {
        uint32_t e = p->evbuf[i].events;
        uint32_t out = ORB_POLL_NONE;
        if (e & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) out |= ORB_POLL_READ;
        if (e & EPOLLOUT) out |= ORB_POLL_WRITE;
        if (e & (EPOLLRDHUP | EPOLLHUP)) out |= ORB_POLL_EOF;
        if (e & EPOLLERR) out |= ORB_POLL_ERR;
        events[i].fd = p->evbuf[i].data.fd;
        events[i].events = out;
    }
    return n;
}

const poller_ops_t g_poller_epoll_ops = {
    .name = "epoll",
    .create = epoll_impl_create,
    .destroy = epoll_impl_destroy,
    .set = epoll_impl_set,
    .del = epoll_impl_del,
    .wait = epoll_impl_wait,
};

#endif
