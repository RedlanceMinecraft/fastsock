#include "common.h"

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool g_verbose = false;
static proxy_ctx_t *g_ctx = NULL;
static volatile sig_atomic_t g_dump_stats = 0;

void log_info(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "[orb-sockd] ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

void log_err(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "[orb-sockd] ERROR: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

void log_dbg(const char *fmt, ...) {
    if (!g_verbose) return;
    va_list ap;
    fprintf(stderr, "[orb-sockd] DEBUG: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void on_signal(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        if (g_ctx) proxy_request_stop(g_ctx);
    } else if (sig == SIGHUP) {
        if (g_ctx) proxy_request_reload(g_ctx);
    } else if (sig == SIGUSR1) {
        g_dump_stats = 1;
    }
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "orb-sockd — Zero-copy / 0-RTT binary-mux socket proxy for OrbStack & Docker\n\n"
        "Usage: %s [options]\n\n"
        "Options:\n"
        "  -r, --route SPEC         Add route or export (repeatable):\n"
        "                             unix:///a.sock->unix:///b.sock     (Linux splice zero-copy)\n"
        "                             fdpass:///a.sock->unix:///b.sock   (SCM_RIGHTS zero-hop)\n"
        "                             export:svc->unix:///real.sock      (export over mux tunnel)\n"
        "                             unix:///in.sock->mux://svc         (mount from mux tunnel)\n"
        "  -c, --config FILE        Load routes/exports from config file (SIGHUP hot-reload)\n"
        "  -L, --mux-listen URI     Listen for ORBMUX v1 tunnel (e.g. tcp://127.0.0.1:17440)\n"
        "  -C, --mux-connect URI    Connect to ORBMUX v1 tunnel (e.g. tcp://host.orb.internal:17440)\n"
        "  -s, --ctl PATH           Control & JSON stats Unix socket path\n"
        "  -v, --verbose            Enable debug logging\n"
        "  -h, --help               Show this help\n",
        prog);
}

int main(int argc, char **argv) {
    static const struct option long_opts[] = {
        { "route",       required_argument, NULL, 'r' },
        { "config",      required_argument, NULL, 'c' },
        { "mux-listen",  required_argument, NULL, 'L' },
        { "mux-connect", required_argument, NULL, 'C' },
        { "ctl",         required_argument, NULL, 's' },
        { "verbose",     no_argument,       NULL, 'v' },
        { "help",        no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    const char *config_path = NULL;
    const char *mux_listen = NULL;
    const char *mux_connect = NULL;
    const char *ctl_path = NULL;
    const char *cli_specs[ORB_MAX_ROUTES + ORB_MAX_EXPORTS];
    size_t cli_spec_count = 0;

    int opt;
    while ((opt = getopt_long(argc, argv, "r:c:L:C:s:vh", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'r':
            if (cli_spec_count < (sizeof(cli_specs) / sizeof(cli_specs[0]))) {
                cli_specs[cli_spec_count++] = optarg;
            }
            break;
        case 'c':
            config_path = optarg;
            break;
        case 'L':
            mux_listen = optarg;
            break;
        case 'C':
            mux_connect = optarg;
            break;
        case 's':
            ctl_path = optarg;
            break;
        case 'v':
            g_verbose = true;
            break;
        case 'h':
        default:
            print_usage(argv[0]);
            return (opt == 'h') ? 0 : 1;
        }
    }

    if (mux_listen && mux_connect) {
        log_err("cannot specify both --mux-listen and --mux-connect");
        return 1;
    }

    proxy_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    for (size_t i = 0; i < cli_spec_count; i++) {
        if (parse_spec_line(cli_specs[i], &cfg) < 0) {
            log_err("failed to parse -r spec: %s", cli_specs[i]);
            return 1;
        }
    }
    if (config_path) {
        if (load_config_file(config_path, &cfg) < 0) {
            return 1;
        }
    }
    if (cfg.route_count == 0 && cfg.export_count == 0 && !mux_listen && !mux_connect) {
        print_usage(argv[0]);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);

    proxy_ctx_t *ctx = proxy_create(ctl_path);
    if (!ctx) {
        log_err("failed to initialize proxy context");
        return 1;
    }
    g_ctx = ctx;

    if (mux_listen && proxy_configure_mux_listen(ctx, mux_listen) < 0) {
        proxy_destroy(ctx);
        return 1;
    }
    if (mux_connect && proxy_configure_mux_connect(ctx, mux_connect) < 0) {
        proxy_destroy(ctx);
        return 1;
    }
    if (proxy_apply_config(ctx, &cfg) < 0) {
        proxy_destroy(ctx);
        return 1;
    }

    log_info("started (%zu routes, %zu exports)", cfg.route_count, cfg.export_count);

    for (;;) {
        int rc = proxy_run(ctx);
        if (g_dump_stats) {
            g_dump_stats = 0;
            proxy_dump_stats(ctx);
        }
        if (rc == 1) {
            /* SIGHUP hot-reload */
            if (config_path) {
                proxy_config_t ncfg;
                memset(&ncfg, 0, sizeof(ncfg));
                for (size_t i = 0; i < cli_spec_count; i++) {
                    (void)parse_spec_line(cli_specs[i], &ncfg);
                }
                if (load_config_file(config_path, &ncfg) == 0) {
                    if (proxy_apply_config(ctx, &ncfg) == 0) {
                        log_info("hot-reloaded %s (%zu routes, %zu exports)",
                                 config_path, ncfg.route_count, ncfg.export_count);
                    }
                }
            }
            continue;
        }
        break;
    }

    proxy_dump_stats(ctx);
    proxy_destroy(ctx);
    g_ctx = NULL;
    return 0;
}
