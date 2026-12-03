#if defined(__linux__)

#include "poller.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

struct poller {
    int epfd;
    uint8_t *masks;
    size_t masks_cap;
    struct epoll_event *evbuf;
    int evbuf_cap;
};

static int ensure_mask_cap(poller_t *p, int fd) {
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

poller_t *poller_create(void) {
    poller_t *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (p->epfd < 0) {
        free(p);
        return NULL;
    }
    p->evbuf_cap = 512;
    p->evbuf = malloc((size_t)p->evbuf_cap * sizeof(struct epoll_event));
    if (!p->evbuf) {
        close(p->epfd);
        free(p);
        return NULL;
    }
    return p;
}

void poller_destroy(poller_t *p) {
    if (!p) return;
    if (p->epfd >= 0) close(p->epfd);
    free(p->masks);
    free(p->evbuf);
    free(p);
}

int poller_set(poller_t *p, int fd, uint32_t mask) {
    if (ensure_mask_cap(p, fd) < 0) return -1;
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

void poller_del(poller_t *p, int fd) {
    if (!p || fd < 0 || (size_t)fd >= p->masks_cap) return;
    if (p->masks[fd] == 0) return;
    (void)epoll_ctl(p->epfd, EPOLL_CTL_DEL, fd, NULL);
    p->masks[fd] = 0;
}

int poller_wait(poller_t *p, poll_event_t *events, int max_events, int timeout_ms) {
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

#endif
