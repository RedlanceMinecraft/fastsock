#include "common.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static char *trim_ws(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

/*
 * Supported spec formats:
 *   1) Export local endpoint into the binary mux tunnel:
 *      export:<service_name> -> <target_uri>
 *      (e.g. export:gpg-agent -> unix:///Users/me/.gnupg/S.gpg-agent)
 *
 *   2) Mount remote mux service as local Unix/TCP listener:
 *      [name@]<listen_uri> -> mux://<service_name>
 *      (e.g. unix:///run/orb-sockets/gpg.sock?mode=0660 -> mux://gpg-agent)
 *
 *   3) Direct zero-copy route (container <-> container or tcp/unix):
 *      [name@]<listen_uri> -> <target_uri>
 *      (e.g. unix:///run/a.sock -> unix:///run/b.sock)
 *
 *   4) Zero-hop SCM_RIGHTS FD-handoff broker:
 *      fdpass:///run/orb-sockets/db.fdpass -> unix:///var/run/pg.sock
 */
int parse_spec_line(const char *spec, proxy_config_t *cfg) {
    if (!spec || !cfg) return -1;

    char buf[ORB_MAX_URI * 2 + 128];
    if (strlen(spec) >= sizeof(buf)) return -1;
    strcpy(buf, spec);

    char *s = trim_ws(buf);
    if (*s == '\0' || *s == '#') return 0;

    char *sep = strstr(s, "->");
    size_t sep_len = 2;
    if (!sep) {
        char *eq = strchr(s, '=');
        while (eq) {
            if (eq >= s + 5 && strncmp(eq - 5, "?mode", 5) == 0) {
                eq = strchr(eq + 1, '=');
                continue;
            }
            sep = eq;
            sep_len = 1;
            break;
        }
    }
    if (!sep) return -1;

    *sep = '\0';
    char *lhs = trim_ws(s);
    char *rhs = trim_ws(sep + sep_len);

    if (strncmp(lhs, "export:", 7) == 0) {
        if (cfg->export_count >= ORB_MAX_EXPORTS) {
            log_err("too many exports (max %d)", ORB_MAX_EXPORTS);
            return -1;
        }
        const char *svc = trim_ws(lhs + 7);
        if (*svc == '\0' || strlen(svc) >= ORB_MAX_SVC_NAME) {
            log_err("invalid export service name: %s", lhs);
            return -1;
        }
        export_t *ex = &cfg->exports[cfg->export_count];
        memset(ex, 0, sizeof(*ex));
        strncpy(ex->service, svc, sizeof(ex->service) - 1);
        if (parse_endpoint(rhs, &ex->target_ep) < 0 || ex->target_ep.kind == EP_MUX || ex->target_ep.kind == EP_FDPASS) {
            log_err("invalid export target endpoint: %s", rhs);
            return -1;
        }
        cfg->export_count++;
        return 0;
    }

    if (cfg->route_count >= ORB_MAX_ROUTES) {
        log_err("too many routes (max %d)", ORB_MAX_ROUTES);
        return -1;
    }
    route_t *r = &cfg->routes[cfg->route_count];
    memset(r, 0, sizeof(*r));
    r->listen_fd = -1;

    char *scheme = strstr(lhs, "://");
    char *at = strchr(lhs, '@');
    if (at && scheme && at < scheme) {
        *at = '\0';
        char *nm = trim_ws(lhs);
        size_t nlen = strlen(nm);
        if (nlen >= sizeof(r->name)) nlen = sizeof(r->name) - 1;
        memcpy(r->name, nm, nlen);
        r->name[nlen] = '\0';
        lhs = trim_ws(at + 1);
    }

    if (parse_endpoint(lhs, &r->listen_ep) < 0 || r->listen_ep.kind == EP_MUX) {
        log_err("invalid listen endpoint: %s", lhs);
        return -1;
    }
    if (parse_endpoint(rhs, &r->target_ep) < 0 || r->target_ep.kind == EP_FDPASS) {
        log_err("invalid target endpoint: %s", rhs);
        return -1;
    }
    if (r->listen_ep.kind == EP_FDPASS && r->target_ep.kind == EP_MUX) {
        log_err("fdpass:// cannot target a remote mux:// service (SCM_RIGHTS is same-kernel)");
        return -1;
    }
    if (r->name[0] == '\0') {
        snprintf(r->name, sizeof(r->name), "route-%zu", cfg->route_count);
    }
    cfg->route_count++;
    return 0;
}

int load_config_file(const char *path, proxy_config_t *cfg) {
    FILE *f = fopen(path, "r");
    if (!f) {
        log_err("cannot open config file: %s", path);
        return -1;
    }
    char line[ORB_MAX_URI * 2 + 128];
    unsigned int lineno = 0;

    while (fgets(line, sizeof(line), f)) {
        lineno++;
        char *s = trim_ws(line);
        if (*s == '\0' || *s == '#') continue;
        char *hash = strstr(s, " #");
        if (hash) *hash = '\0';
        s = trim_ws(s);
        if (*s == '\0') continue;

        if (parse_spec_line(s, cfg) < 0) {
            log_err("%s:%u: invalid directive: %s", path, lineno, s);
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    return 0;
}
