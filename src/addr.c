#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int set_nonblock_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;

    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) {
        (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    }
    return 0;
}

static void set_max_sockbuf(int fd, int optname) {
    static const int sizes[] = { 4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024, 256 * 1024 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        int sz = sizes[i];
        if (setsockopt(fd, SOL_SOCKET, optname, &sz, sizeof(sz)) == 0) break;
    }
}

void tune_stream_socket(int fd, ep_kind_t kind) {
    int one = 1;
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (kind == EP_TCP) {
        /* Preserve OS TCP buffer autotuning so 10k+ concurrent sockets don't pin GiBs of kernel memory */
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    } else {
        set_max_sockbuf(fd, SO_SNDBUF);
        set_max_sockbuf(fd, SO_RCVBUF);
    }
}

void tune_tunnel_socket(int fd, ep_kind_t kind) {
    int one = 1;
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    set_max_sockbuf(fd, SO_SNDBUF);
    set_max_sockbuf(fd, SO_RCVBUF);
    if (kind == EP_TCP) {
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    }
}

static int parse_unix_query(char *path, mode_t *mode_out) {
    char *q = strchr(path, '?');
    if (!q) return 0;
    *q++ = '\0';
    if (strncmp(q, "mode=", 5) == 0) {
        char *end = NULL;
        unsigned long val = strtoul(q + 5, &end, 8);
        if (!end || *end != '\0' || val > 0777) {
            return -1;
        }
        *mode_out = (mode_t)val;
    }
    return 0;
}

int parse_endpoint(const char *uri, endpoint_t *out) {
    if (!uri || !out || strlen(uri) >= ORB_MAX_URI) return -1;
    memset(out, 0, sizeof(*out));
    strncpy(out->raw, uri, sizeof(out->raw) - 1);

    if (strncmp(uri, "unix://", 7) == 0 || strncmp(uri, "fdpass://", 9) == 0 || strncmp(uri, "shm://", 6) == 0) {
        bool is_fdpass = (strncmp(uri, "fdpass://", 9) == 0);
        bool is_shm = (strncmp(uri, "shm://", 6) == 0);
        const char *p = uri + (is_fdpass ? 9 : (is_shm ? 6 : 7));
        if (*p == '\0') return -1;
        out->kind = is_fdpass ? EP_FDPASS : (is_shm ? EP_SHM : EP_UNIX);
        strncpy(out->host_or_path, p, sizeof(out->host_or_path) - 1);
        if (parse_unix_query(out->host_or_path, &out->unix_mode) < 0) {
            return -1;
        }
        if (out->host_or_path[0] == '@') {
#if defined(__linux__)
            out->unix_abstract = true;
#else
            log_err("abstract unix sockets (@name) are only supported on Linux: %s", uri);
            return -1;
#endif
        }
        struct sockaddr_un dummy;
        if (strlen(out->host_or_path) >= sizeof(dummy.sun_path)) {
            log_err("unix socket path too long (%zu >= %zu): %s",
                    strlen(out->host_or_path), sizeof(dummy.sun_path), out->host_or_path);
            return -1;
        }
        return 0;
    }

    if (strncmp(uri, "mux://", 6) == 0) {
        const char *p = uri + 6;
        size_t n = strlen(p);
        if (n == 0 || n >= ORB_MAX_SVC_NAME) return -1;
        out->kind = EP_MUX;
        memcpy(out->host_or_path, p, n + 1);
        return 0;
    }

    if (strncmp(uri, "tcp://", 6) == 0 || strncmp(uri, "udp://", 6) == 0) {
        bool is_udp = (uri[0] == 'u');
        const char *p = uri + 6;
        const char *colon = NULL;
        out->kind = is_udp ? EP_UDP : EP_TCP;

        if (*p == '[') {
            const char *rb = strchr(p, ']');
            if (!rb || rb[1] != ':') return -1;
            size_t hlen = (size_t)(rb - (p + 1));
            if (hlen == 0 || hlen >= sizeof(out->host_or_path)) return -1;
            memcpy(out->host_or_path, p + 1, hlen);
            out->host_or_path[hlen] = '\0';
            colon = rb + 1;
        } else {
            colon = strrchr(p, ':');
            if (!colon) return -1;
            size_t hlen = (size_t)(colon - p);
            if (hlen == 0 || hlen >= sizeof(out->host_or_path)) return -1;
            memcpy(out->host_or_path, p, hlen);
            out->host_or_path[hlen] = '\0';
        }

        if (strcmp(colon + 1, "*") == 0) {
            out->port = 0;
            out->wildcard_port = true;
            return 0;
        }

        char *end = NULL;
        unsigned long port = strtoul(colon + 1, &end, 10);
        if (!end || *end != '\0' || port == 0 || port > 65535) return -1;
        out->port = (uint16_t)port;
        return 0;
    }

    if (strncmp(uri, "vsock://", 8) == 0) {
#if defined(__linux__)
        const char *p = uri + 8;
        const char *colon = strchr(p, ':');
        if (!colon) return -1;
        out->kind = EP_VSOCK;
        if (strncmp(p, "any:", 4) == 0) {
            out->vsock_cid = VMADDR_CID_ANY;
        } else if (strncmp(p, "host:", 5) == 0) {
            out->vsock_cid = VMADDR_CID_HOST;
        } else {
            char *end = NULL;
            out->vsock_cid = (uint32_t)strtoul(p, &end, 10);
            if (end != colon) return -1;
        }
        char *end2 = NULL;
        out->vsock_port = (uint32_t)strtoul(colon + 1, &end2, 10);
        if (!end2 || *end2 != '\0' || out->vsock_port == 0) return -1;
        return 0;
#else
        log_err("vsock:// endpoints are supported inside Linux VM guests (AF_VSOCK): %s", uri);
        return -1;
#endif
    }

    return -1;
}

static socklen_t fill_unix_addr(const endpoint_t *ep, struct sockaddr_un *sun) {
    memset(sun, 0, sizeof(*sun));
    sun->sun_family = AF_UNIX;
    if (ep->unix_abstract) {
        size_t n = strlen(ep->host_or_path + 1);
        sun->sun_path[0] = '\0';
        memcpy(sun->sun_path + 1, ep->host_or_path + 1, n);
        return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    }
    size_t n = strlen(ep->host_or_path);
    if (n >= sizeof(sun->sun_path)) n = sizeof(sun->sun_path) - 1;
    memcpy(sun->sun_path, ep->host_or_path, n);
    sun->sun_path[n] = '\0';
    return (socklen_t)sizeof(*sun);
}

void cleanup_listener_ep(const endpoint_t *ep) {
    if (!ep) return;
    if ((ep->kind != EP_UNIX && ep->kind != EP_FDPASS && ep->kind != EP_SHM) || ep->unix_abstract) return;
    struct stat st;
    if (lstat(ep->host_or_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
        (void)unlink(ep->host_or_path);
    }
}

int create_listener(const endpoint_t *ep) {
    if (ep->kind == EP_UNIX || ep->kind == EP_FDPASS || ep->kind == EP_SHM) {
        if (!ep->unix_abstract) {
            struct stat st;
            if (lstat(ep->host_or_path, &st) == 0) {
                if (S_ISSOCK(st.st_mode)) {
                    (void)unlink(ep->host_or_path);
                } else {
                    log_err("refusing to overwrite non-socket path: %s", ep->host_or_path);
                    return -1;
                }
            }
        }
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (set_nonblock_cloexec(fd) < 0) {
            close(fd);
            return -1;
        }
        struct sockaddr_un sun;
        socklen_t len = fill_unix_addr(ep, &sun);
        if (bind(fd, (struct sockaddr *)&sun, len) < 0) {
            log_err("bind(%s): %s", ep->raw, strerror(errno));
            close(fd);
            return -1;
        }
        if (!ep->unix_abstract && ep->unix_mode != 0) {
            if (chmod(ep->host_or_path, ep->unix_mode) < 0) {
                log_err("chmod(%s, %o): %s", ep->host_or_path, ep->unix_mode, strerror(errno));
            }
        }
        if (listen(fd, ORB_LISTEN_BACKLOG) < 0) {
            log_err("listen(%s): %s", ep->raw, strerror(errno));
            close(fd);
            cleanup_listener_ep(ep);
            return -1;
        }
        return fd;
    }

    if (ep->kind == EP_TCP || ep->kind == EP_UDP) {
        if (ep->wildcard_port || ep->port == 0) return -1;
        char port_str[16];
        snprintf(port_str, sizeof(port_str), "%u", ep->port);
        struct addrinfo hints, *res = NULL, *it = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = (ep->kind == EP_UDP) ? SOCK_DGRAM : SOCK_STREAM;
        hints.ai_flags = AI_PASSIVE;

        const char *host = (strcmp(ep->host_or_path, "*") == 0) ? NULL : ep->host_or_path;
        int rc = getaddrinfo(host, port_str, &hints, &res);
        if (rc != 0) {
            log_err("getaddrinfo(%s): %s", ep->raw, gai_strerror(rc));
            return -1;
        }

        int fd = -1;
        for (it = res; it != NULL; it = it->ai_next) {
            fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
            if (fd < 0) continue;
            int one = 1;
            (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
            (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
            if (set_nonblock_cloexec(fd) < 0) {
                close(fd);
                fd = -1;
                continue;
            }
            if (ep->kind == EP_UDP) {
                set_max_sockbuf(fd, SO_SNDBUF);
                set_max_sockbuf(fd, SO_RCVBUF);
                if (bind(fd, it->ai_addr, it->ai_addrlen) == 0) {
                    break;
                }
            } else {
                if (bind(fd, it->ai_addr, it->ai_addrlen) == 0 &&
                    listen(fd, ORB_LISTEN_BACKLOG) == 0) {
                    break;
                }
            }
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
        if (fd < 0) {
            log_err("failed to bind/listen on %s: %s", ep->raw, strerror(errno));
        }
        return fd;
    }

#if defined(__linux__)
    if (ep->kind == EP_VSOCK) {
        int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd < 0) {
            log_err("socket(AF_VSOCK): %s", strerror(errno));
            return -1;
        }
        if (set_nonblock_cloexec(fd) < 0) {
            close(fd);
            return -1;
        }
        struct sockaddr_vm svm;
        memset(&svm, 0, sizeof(svm));
        svm.svm_family = AF_VSOCK;
        svm.svm_cid = ep->vsock_cid;
        svm.svm_port = ep->vsock_port;
        if (bind(fd, (struct sockaddr *)&svm, sizeof(svm)) < 0 ||
            listen(fd, ORB_LISTEN_BACKLOG) < 0) {
            log_err("bind/listen(%s): %s", ep->raw, strerror(errno));
            close(fd);
            return -1;
        }
        return fd;
    }
#endif

    return -1;
}

int start_connect(const endpoint_t *ep, bool *in_progress) {
    *in_progress = false;

    if (ep->kind == EP_UNIX || ep->kind == EP_SHM) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (set_nonblock_cloexec(fd) < 0) {
            close(fd);
            return -1;
        }
        tune_stream_socket(fd, EP_UNIX);
        struct sockaddr_un sun;
        socklen_t len = fill_unix_addr(ep, &sun);
        int rc = connect(fd, (struct sockaddr *)&sun, len);
        if (rc < 0) {
            if (errno == EINPROGRESS || errno == EAGAIN) {
                *in_progress = true;
                return fd;
            }
            close(fd);
            return -1;
        }
        return fd;
    }

    if (ep->kind == EP_TCP || ep->kind == EP_UDP) {
        if (ep->wildcard_port || ep->port == 0) return -1;
        char port_str[16];
        snprintf(port_str, sizeof(port_str), "%u", ep->port);
        struct addrinfo hints, *res = NULL, *it = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = (ep->kind == EP_UDP) ? SOCK_DGRAM : SOCK_STREAM;

        int rc = getaddrinfo(ep->host_or_path, port_str, &hints, &res);
        if (rc != 0) {
            log_dbg("getaddrinfo(%s): %s", ep->raw, gai_strerror(rc));
            return -1;
        }
        int fd = -1;
        for (it = res; it != NULL; it = it->ai_next) {
            fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
            if (fd < 0) continue;
            if (set_nonblock_cloexec(fd) < 0) {
                close(fd);
                fd = -1;
                continue;
            }
            if (ep->kind == EP_UDP) {
                set_max_sockbuf(fd, SO_SNDBUF);
                set_max_sockbuf(fd, SO_RCVBUF);
            } else {
                tune_stream_socket(fd, EP_TCP);
            }
            int c = connect(fd, it->ai_addr, it->ai_addrlen);
            if (c == 0) break;
            if (ep->kind == EP_TCP && errno == EINPROGRESS) {
                *in_progress = true;
                break;
            }
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
        return fd;
    }

#if defined(__linux__)
    if (ep->kind == EP_VSOCK) {
        int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (set_nonblock_cloexec(fd) < 0) {
            close(fd);
            return -1;
        }
        tune_stream_socket(fd, EP_VSOCK);
        struct sockaddr_vm svm;
        memset(&svm, 0, sizeof(svm));
        svm.svm_family = AF_VSOCK;
        svm.svm_cid = ep->vsock_cid;
        svm.svm_port = ep->vsock_port;
        int c = connect(fd, (struct sockaddr *)&svm, sizeof(svm));
        if (c < 0) {
            if (errno == EINPROGRESS) {
                *in_progress = true;
                return fd;
            }
            close(fd);
            return -1;
        }
        return fd;
    }
#endif

    return -1;
}

/*
 * Zero-hop FD handoff via SCM_RIGHTS:
 * Sends the connected upstream socket FD directly to the client over AF_UNIX.
 * Once sent, orb-sockd closes its copy and leaves the data path completely (0% CPU).
 */
int send_fd_scm_rights(int sock_fd, int fd_to_send) {
    /* Clear O_NONBLOCK on the handed-off FD so blocking clients work out of the box */
    int fl = fcntl(fd_to_send, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) {
        (void)fcntl(fd_to_send, F_SETFL, fl & ~O_NONBLOCK);
    }

    char ack = 'O';
    struct iovec iov = { .iov_base = &ack, .iov_len = 1 };

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    ssize_t n = sendmsg(sock_fd, &msg, flags);
    return (n == 1) ? 0 : -1;
}

int recv_fd_scm_rights(int sock_fd) {
    char ack = 0;
    struct iovec iov = { .iov_base = &ack, .iov_len = 1 };

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    ssize_t n = recvmsg(sock_fd, &msg, 0);
    if (n != 1 || ack != 'O') return -1;

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
        return -1;
    }
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}
