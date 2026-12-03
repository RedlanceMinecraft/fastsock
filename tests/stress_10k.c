/*
 * tests/stress_10k.c — High-concurrency production stress test for orb-sockd
 *
 * Reproduces live 10k-65k+ connection workloads (thousands of simultaneous
 * persistent WebSocket clients + massive concurrent short-lived API bursts)
 * across two orb-sockd instances connected over ORBMUX (shm:// or tcp://).
 *
 * Runs echo backends in separate child processes so client and backend each
 * get their own full RLIMIT_NOFILE budget (enabling 30,000+ simultaneous live
 * streams and 70,000+ total streams on a single host).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <libproc.h>
#include <sys/event.h>
#else
#include <sys/epoll.h>
#endif

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void raise_nofile(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return;
    rlim_t want = 131072;
    if (rl.rlim_max != RLIM_INFINITY && want > rl.rlim_max) want = rl.rlim_max;
    if (rl.rlim_cur < want) {
        rl.rlim_cur = want;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
            static const rlim_t fb[] = { 65536, 32768, 16384, 10240 };
            for (size_t i = 0; i < sizeof(fb) / sizeof(fb[0]); i++) {
                rl.rlim_cur = fb[i];
                if (setrlimit(RLIMIT_NOFILE, &rl) == 0) break;
            }
        }
    }
}

static int set_nb(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static double get_pid_rss_mb(pid_t pid) {
#if defined(__APPLE__)
    struct rusage_info_v4 ri;
    memset(&ri, 0, sizeof(ri));
    if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&ri) == 0) {
        return (double)ri.ri_phys_footprint / (1024.0 * 1024.0);
    }
    return -1.0;
#else
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1.0;
    double mb = -1.0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            unsigned long kb = 0;
            if (sscanf(line + 6, "%lu", &kb) == 1) mb = (double)kb / 1024.0;
            break;
        }
    }
    fclose(f);
    return mb;
#endif
}

/* ---------- Separate-process echo backend on AF_UNIX ---------- */

static volatile sig_atomic_t g_backend_stop = 0;
static void on_backend_sig(int sig) { (void)sig; g_backend_stop = 1; }

static void run_backend_process(const char *sock_path) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_backend_sig);
    signal(SIGINT, on_backend_sig);
    raise_nofile();

    unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) _exit(2);
    set_nb(lfd);
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock_path);
    if (bind(lfd, (struct sockaddr *)&su, sizeof(su)) < 0 || listen(lfd, 4096) < 0) {
        perror("backend bind/listen");
        _exit(3);
    }

#if defined(__APPLE__)
    int pfd = kqueue();
    struct kevent ev;
    EV_SET(&ev, lfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    kevent(pfd, &ev, 1, NULL, 0, NULL);
    struct kevent evs[1024];
#else
    int pfd = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = lfd };
    epoll_ctl(pfd, EPOLL_CTL_ADD, lfd, &ev);
    struct epoll_event evs[1024];
#endif

    uint8_t buf[4096];
    while (!g_backend_stop) {
#if defined(__APPLE__)
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
        int n = kevent(pfd, NULL, 0, evs, 1024, &ts);
#else
        int n = epoll_wait(pfd, evs, 1024, 20);
#endif
        for (int i = 0; i < n; i++) {
#if defined(__APPLE__)
            int fd = (int)evs[i].ident;
#else
            int fd = evs[i].data.fd;
#endif
            if (fd == lfd) {
                for (;;) {
                    int cfd = accept(lfd, NULL, NULL);
                    if (cfd < 0) break;
                    set_nb(cfd);
#if defined(__APPLE__)
                    struct kevent cev;
                    EV_SET(&cev, cfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
                    kevent(pfd, &cev, 1, NULL, 0, NULL);
#else
                    struct epoll_event cev = { .events = EPOLLIN, .data.fd = cfd };
                    epoll_ctl(pfd, EPOLL_CTL_ADD, cfd, &cev);
#endif
                }
            } else {
                for (;;) {
                    ssize_t r = read(fd, buf, sizeof(buf));
                    if (r > 0) {
                        ssize_t off = 0;
                        while (off < r) {
                            ssize_t w = write(fd, buf + off, (size_t)(r - off));
                            if (w > 0) {
                                off += w;
                            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                                struct pollfd wp = { .fd = fd, .events = POLLOUT };
                                poll(&wp, 1, 1000);
                            } else {
                                off = -1;
                                break;
                            }
                        }
                        if (off < 0) { close(fd); break; }
                    } else if (r == 0) {
                        close(fd);
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        close(fd);
                        break;
                    }
                }
            }
        }
    }
    close(pfd);
    close(lfd);
    unlink(sock_path);
    _exit(0);
}

static int connect_unix(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&su, sizeof(su)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_client(bool use_unix, const char *unix_path, uint16_t tcp_port) {
    if (use_unix) return connect_unix(unix_path);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(tcp_port);
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int rw_exact(int fd, const uint8_t *tx, uint8_t *rx, size_t len, int timeout_ms) {
    size_t sent = 0, got = 0;
    double deadline = now_ms() + timeout_ms;
    while (sent < len || got < len) {
        int rem = (int)(deadline - now_ms());
        if (rem <= 0) return -1;
        struct pollfd p = { .fd = fd, .events = 0 };
        if (sent < len) p.events |= POLLOUT;
        if (got < len) p.events |= POLLIN;
        int rc = poll(&p, 1, rem);
        if (rc <= 0) return -1;
        if ((p.revents & POLLOUT) && sent < len) {
            ssize_t w = write(fd, tx + sent, len - sent);
            if (w < 0 && errno != EAGAIN && errno != EINTR) return -1;
            if (w > 0) sent += (size_t)w;
        }
        if ((p.revents & POLLIN) && got < len) {
            ssize_t r = read(fd, rx + got, len - got);
            if (r <= 0 && errno != EAGAIN && errno != EINTR) return -1;
            if (r > 0) got += (size_t)r;
        }
        if (p.revents & (POLLERR | POLLHUP)) {
            if (got < len) return -1;
        }
    }
    return memcmp(tx, rx, len) == 0 ? 0 : -2;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static bool query_ctl_stats(const char *ctl_path, char *out, size_t cap) {
    int fd = connect_unix(ctl_path);
    if (fd < 0) return false;
    if (write(fd, "stats\n", 6) != 6) {
        close(fd);
        return false;
    }
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) return false;
    out[n] = '\0';
    return true;
}

typedef struct {
    bool use_unix;
    const char *api_sock;
    uint16_t api_port;
    int count;
    double *latencies_ms;
    atomic_int errors;
} churn_arg_t;

static void *churn_worker(void *arg) {
    churn_arg_t *c = (churn_arg_t *)arg;
    uint8_t tx[64], rx[64];
    for (int i = 0; i < c->count; i++) {
        snprintf((char *)tx, sizeof(tx), "API-REQ-%08d-WINGS-HEALTHCHECK-OK!", i);
        double t0 = now_ms();
        int fd = connect_client(c->use_unix, c->api_sock, c->api_port);
        if (fd < 0) {
            atomic_fetch_add(&c->errors, 1);
            c->latencies_ms[i] = 9999.0;
            continue;
        }
        set_nb(fd);
        int rc = rw_exact(fd, tx, rx, 38, 5000);
        close(fd);
        double t1 = now_ms();
        if (rc != 0) {
            atomic_fetch_add(&c->errors, 1);
            c->latencies_ms[i] = 9999.0;
        } else {
            c->latencies_ms[i] = t1 - t0;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr,
                "Usage: %s <orb-sockd-bin> <shm|tcp> <auto|io_uring|epoll|kqueue> [persistent=4000] [churn=2000]\n",
                argv[0]);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    raise_nofile();

    const char *bin = argv[1];
    const char *transport = argv[2];
    const char *poller = argv[3];
    int n_persist = argc >= 5 ? atoi(argv[4]) : 4000;
    int n_churn = argc >= 6 ? atoi(argv[5]) : 2000;

    pid_t self = getpid();
    char dir[64];
    snprintf(dir, sizeof(dir), "/tmp/orb_stress_%d", (int)self);
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s", dir, dir);
    if (system(cmd) != 0) return 1;

    char ws_backend[100], api_backend[100], mux_uri[256], ctl_host[100], ctl_guest[100];
    snprintf(ws_backend, sizeof(ws_backend), "%s/ws_backend.sock", dir);
    snprintf(api_backend, sizeof(api_backend), "%s/api_backend.sock", dir);
    snprintf(ctl_host, sizeof(ctl_host), "%s/ctl_host.sock", dir);
    snprintf(ctl_guest, sizeof(ctl_guest), "%s/ctl_guest.sock", dir);

    uint16_t base_port = (uint16_t)(22000 + (self % 10000));
    uint16_t mux_port = base_port;
    uint16_t ws_port = (uint16_t)(base_port + 1);
    uint16_t api_port = (uint16_t)(base_port + 2);

    if (strcmp(transport, "shm") == 0) {
        snprintf(mux_uri, sizeof(mux_uri), "shm://%s/mux.sock", dir);
    } else if (strcmp(transport, "dax") == 0) {
        snprintf(mux_uri, sizeof(mux_uri), "dax://%s/mux.dax@unix://%s/mux_db.sock", dir, dir);
    } else {
        snprintf(mux_uri, sizeof(mux_uri), "tcp://127.0.0.1:%u", mux_port);
    }

    /* 1. Start both echo backends in separate child processes (full per-process FD budget) */
    pid_t ws_b_pid = fork();
    if (ws_b_pid == 0) run_backend_process(ws_backend);
    pid_t api_b_pid = fork();
    if (api_b_pid == 0) run_backend_process(api_backend);

    for (int i = 0; i < 100; i++) {
        if (access(ws_backend, F_OK) == 0 && access(api_backend, F_OK) == 0) break;
        usleep(10000);
    }

    /* 2. Spawn guest orb-sockd */
    char ex_ws[256], ex_api[256];
    snprintf(ex_ws, sizeof(ex_ws), "export:ws->unix://%s", ws_backend);
    snprintf(ex_api, sizeof(ex_api), "export:api->unix://%s", api_backend);

    pid_t guest_pid = fork();
    if (guest_pid == 0) {
        execl(bin, bin, "-P", poller, "-L", mux_uri, "-s", ctl_guest,
              "-r", ex_ws, "-r", ex_api, NULL);
        perror("exec guest orb-sockd");
        _exit(127);
    }
    usleep(200000);

    /* 3. Spawn host orb-sockd (switch to unix:// above loopback TIME_WAIT port ceiling) */
    bool use_unix_ws = (n_persist > 4500);
    bool use_unix_api = (n_churn > 4500);
    char ws_front_sock[100], api_front_sock[100];
    snprintf(ws_front_sock, sizeof(ws_front_sock), "%s/ws_front.sock", dir);
    snprintf(api_front_sock, sizeof(api_front_sock), "%s/api_front.sock", dir);

    char rt_ws[256], rt_api[256];
    if (use_unix_ws) snprintf(rt_ws, sizeof(rt_ws), "unix://%s->mux://ws", ws_front_sock);
    else snprintf(rt_ws, sizeof(rt_ws), "tcp://127.0.0.1:%u->mux://ws", ws_port);

    if (use_unix_api) snprintf(rt_api, sizeof(rt_api), "unix://%s->mux://api", api_front_sock);
    else snprintf(rt_api, sizeof(rt_api), "tcp://127.0.0.1:%u->mux://api", api_port);

    pid_t host_pid = fork();
    if (host_pid == 0) {
        execl(bin, bin, "-P", poller, "-C", mux_uri, "-s", ctl_host,
              "-r", rt_ws, "-r", rt_api, NULL);
        perror("exec host orb-sockd");
        _exit(127);
    }

    char stats[2048] = {0};
    bool connected = false;
    for (int i = 0; i < 100; i++) {
        if (query_ctl_stats(ctl_host, stats, sizeof(stats)) && strstr(stats, "\"mux_connected\":true")) {
            connected = true;
            break;
        }
        usleep(50000);
    }
    if (!connected) {
        fprintf(stderr, "FAIL: orb-sockd mux did not connect! stats=%s\n", stats);
        kill(host_pid, SIGTERM);
        kill(guest_pid, SIGTERM);
        kill(ws_b_pid, SIGTERM);
        kill(api_b_pid, SIGTERM);
        return 1;
    }

    printf("=== STRESS TEST: transport=%s poller=%s persistent=%d churn=%d (total=%d streams) ===\n",
           transport, poller, n_persist, n_churn, n_persist + n_churn);

    /* 4. Open `n_persist` simultaneous persistent streams */
    int *pfds = calloc((size_t)n_persist, sizeof(int));
    double t_open0 = now_ms();
    int open_fail = 0;
    for (int i = 0; i < n_persist; i++) {
        int fd = connect_client(use_unix_ws, ws_front_sock, ws_port);
        if (fd < 0) {
            if (open_fail == 0) perror("first persistent connect failed");
            open_fail++;
            pfds[i] = -1;
            continue;
        }
        set_nb(fd);
        pfds[i] = fd;
        uint8_t tx[16], rx[16];
        snprintf((char *)tx, sizeof(tx), "WS%012d", i);
        if (rw_exact(fd, tx, rx, 14, 5000) != 0) {
            open_fail++;
            close(fd);
            pfds[i] = -1;
        }
    }
    double t_open1 = now_ms();
    printf("[1] Opened & handshaked %d/%d persistent streams in %.1f ms (%.0f conn/s = %.0f conn/min)\n",
           n_persist - open_fail, n_persist, t_open1 - t_open0,
           (n_persist - open_fail) / ((t_open1 - t_open0) / 1000.0),
           (n_persist - open_fail) / ((t_open1 - t_open0) / 60000.0));

    /* 5. WHILE ALL persistent streams stay open, blast `n_churn` concurrent API requests */
    const int n_threads = 16;
    int per_th = n_churn / n_threads;
    int actual_churn = per_th * n_threads;
    double *all_lat = calloc((size_t)actual_churn, sizeof(double));
    churn_arg_t cargs[16];
    pthread_t cths[16];

    double t_ch0 = now_ms();
    for (int t = 0; t < n_threads; t++) {
        cargs[t].use_unix = use_unix_api;
        cargs[t].api_sock = api_front_sock;
        cargs[t].api_port = api_port;
        cargs[t].count = per_th;
        cargs[t].latencies_ms = all_lat + t * per_th;
        atomic_store(&cargs[t].errors, 0);
        pthread_create(&cths[t], NULL, churn_worker, &cargs[t]);
    }

    int ws_ping_fail = 0;
    for (int i = 0; i < n_persist; i += (n_persist > 1000 ? n_persist / 1000 : 1)) {
        if (pfds[i] < 0) continue;
        uint8_t tx[24], rx[24];
        snprintf((char *)tx, sizeof(tx), "PING-%010d-LIVE", i);
        if (rw_exact(pfds[i], tx, rx, 20, 5000) != 0) ws_ping_fail++;
    }

    int churn_errs = 0;
    for (int t = 0; t < n_threads; t++) {
        pthread_join(cths[t], NULL);
        churn_errs += atomic_load(&cargs[t].errors);
    }
    double t_ch1 = now_ms();

    qsort(all_lat, (size_t)actual_churn, sizeof(double), cmp_double);
    double p50 = all_lat[actual_churn / 2];
    double p99 = all_lat[(actual_churn * 99) / 100];
    double pmax = all_lat[actual_churn - 1];
    double rate_min = actual_churn / ((t_ch1 - t_ch0) / 60000.0);

    double host_mb = get_pid_rss_mb(host_pid);
    double guest_mb = get_pid_rss_mb(guest_pid);
    printf("[2] Concurrent API churn: %d/%d ok in %.1f ms (%.0f conn/min) | p50=%.2f ms p99=%.2f ms max=%.2f ms | ws_live_err=%d\n",
           actual_churn - churn_errs, actual_churn, t_ch1 - t_ch0, rate_min, p50, p99, pmax, ws_ping_fail);
    printf("[3] Live RAM under %d open streams: host=%.1f MiB | guest=%.1f MiB | total=%.1f MiB\n",
           n_persist - open_fail, host_mb, guest_mb, host_mb + guest_mb);

    /* 6. Close all persistent streams and verify ZERO stream leaks */
    for (int i = 0; i < n_persist; i++) {
        if (pfds[i] >= 0) close(pfds[i]);
    }
    usleep(500000);

    char hstats[2048] = {0}, gstats[2048] = {0};
    query_ctl_stats(ctl_host, hstats, sizeof(hstats));
    query_ctl_stats(ctl_guest, gstats, sizeof(gstats));
    printf("[4] Host stats : %s", hstats);
    printf("    Guest stats: %s", gstats);

    bool host_clean = strstr(hstats, "\"active_mux_streams\":0") != NULL;
    bool guest_clean = strstr(gstats, "\"active_mux_streams\":0") != NULL;

    kill(host_pid, SIGTERM);
    kill(guest_pid, SIGTERM);
    kill(ws_b_pid, SIGTERM);
    kill(api_b_pid, SIGTERM);
    waitpid(host_pid, NULL, 0);
    waitpid(guest_pid, NULL, 0);
    waitpid(ws_b_pid, NULL, 0);
    waitpid(api_b_pid, NULL, 0);

    free(pfds);
    free(all_lat);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    if (system(cmd) != 0) { /* ignore cleanup error */ }

    bool pass = (open_fail == 0) && (churn_errs == 0) && (ws_ping_fail == 0) &&
                host_clean && guest_clean && (p99 < 50.0);
    printf("RESULT: %s\n\n", pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
}
