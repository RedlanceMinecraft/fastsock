#if defined(__APPLE__) || defined(__FreeBSD__)

#include "poller.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/time.h>
#include <unistd.h>

struct poller {
    int kq;
    uint8_t *masks;
    size_t masks_cap;
    struct kevent *evbuf;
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

poller_t *poller_create_backend(const char *backend) {
    if (backend && backend[0] != '\0' &&
        strcmp(backend, "auto") != 0 && strcmp(backend, "kqueue") != 0) {
        errno = EINVAL;
        return NULL;
    }
    return poller_create();
}

const char *poller_backend_name(const poller_t *p) {
    (void)p;
    return "kqueue";
}

poller_t *poller_create(void) {
    poller_t *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->kq = kqueue();
    if (p->kq < 0) {
        free(p);
        return NULL;
    }
    p->evbuf_cap = 512;
    p->evbuf = malloc((size_t)p->evbuf_cap * sizeof(struct kevent));
    if (!p->evbuf) {
        close(p->kq);
        free(p);
        return NULL;
    }
    return p;
}

void poller_destroy(poller_t *p) {
    if (!p) return;
    if (p->kq >= 0) close(p->kq);
    free(p->masks);
    free(p->evbuf);
    free(p);
}

int poller_set(poller_t *p, int fd, uint32_t mask) {
    if (ensure_mask_cap(p, fd) < 0) return -1;
    uint8_t old = p->masks[fd];
    uint8_t want = (uint8_t)(mask & (ORB_POLL_READ | ORB_POLL_WRITE));
    if (old == want) return 0; /* 0-syscall fast path */

    struct kevent changes[2];
    int n = 0;

    if ((old & ORB_POLL_READ) != (want & ORB_POLL_READ)) {
        uint16_t flags = (want & ORB_POLL_READ) ? (EV_ADD | EV_ENABLE) : EV_DELETE;
        EV_SET(&changes[n++], (uintptr_t)fd, EVFILT_READ, flags, 0, 0, NULL);
    }
    if ((old & ORB_POLL_WRITE) != (want & ORB_POLL_WRITE)) {
        uint16_t flags = (want & ORB_POLL_WRITE) ? (EV_ADD | EV_ENABLE) : EV_DELETE;
        EV_SET(&changes[n++], (uintptr_t)fd, EVFILT_WRITE, flags, 0, 0, NULL);
    }

    if (n > 0) {
        if (kevent(p->kq, changes, n, NULL, 0, NULL) < 0) {
            if (errno != ENOENT && errno != EBADF) return -1;
        }
    }
    p->masks[fd] = want;
    return 0;
}

void poller_del(poller_t *p, int fd) {
    if (!p || fd < 0 || (size_t)fd >= p->masks_cap) return;
    uint8_t old = p->masks[fd];
    if (old == 0) return;

    struct kevent changes[2];
    int n = 0;
    if (old & ORB_POLL_READ) {
        EV_SET(&changes[n++], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    }
    if (old & ORB_POLL_WRITE) {
        EV_SET(&changes[n++], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    }
    if (n > 0) {
        (void)kevent(p->kq, changes, n, NULL, 0, NULL);
    }
    p->masks[fd] = 0;
}

int poller_wait(poller_t *p, poll_event_t *events, int max_events, int timeout_ms) {
    if (max_events > p->evbuf_cap) {
        struct kevent *nb = realloc(p->evbuf, (size_t)max_events * sizeof(struct kevent));
        if (!nb) return -1;
        p->evbuf = nb;
        p->evbuf_cap = max_events;
    }

    struct timespec ts;
    struct timespec *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }

    int n = kevent(p->kq, NULL, 0, p->evbuf, max_events, tsp);
    if (n < 0) {
        if (errno == EINTR) return 0;
        return -1;
    }

    int out_n = 0;
    for (int i = 0; i < n; i++) {
        int fd = (int)p->evbuf[i].ident;
        uint32_t ev = ORB_POLL_NONE;
        if (p->evbuf[i].filter == EVFILT_READ) ev |= ORB_POLL_READ;
        if (p->evbuf[i].filter == EVFILT_WRITE) ev |= ORB_POLL_WRITE;
        if (p->evbuf[i].flags & EV_EOF) ev |= ORB_POLL_EOF;
        if (p->evbuf[i].flags & EV_ERROR) ev |= ORB_POLL_ERR;

        /* Coalesce consecutive READ + WRITE events for the same fd */
        if (out_n > 0 && events[out_n - 1].fd == fd) {
            events[out_n - 1].events |= ev;
        } else {
            events[out_n].fd = fd;
            events[out_n].events = ev;
            out_n++;
        }
    }
    return out_n;
}

#endif
