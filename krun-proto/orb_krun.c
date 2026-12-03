/*
 * krun-proto/orb_krun.c — Minimal macOS Hypervisor.framework VMM using libkrun 1.19.8
 *
 * Demonstrates:
 *  1) Real macOS RAM reclamation via KRUN_FREE_PAGE_REPORTING_MODE_REPLACE (vs MODE_DEFAULT)
 *  2) Direct virtio-vsock socket passthrough (krun_add_vsock_port2) bypassing usernet/SSH
 *  3) Native TSI (Transparent Socket Impersonation) TCP port mapping (krun_set_port_map)
 */

#include <libkrun.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr,
            "Usage: %s <rootfs_dir> <replace|default> <guest_mode> [vsock_host_path]\n"
            "  guest_mode: memtest | bench\n", argv[0]);
        return 1;
    }

    const char *rootfs = argv[1];
    bool use_replace = (strcmp(argv[2], "replace") == 0);
    const char *guest_mode = argv[3];
    const char *vsock_path = (argc >= 5) ? argv[4] : "/tmp/orb_krun_vsock.sock";

    (void)krun_set_log_level(1); /* errors only */

    int32_t ctx = krun_create_ctx();
    if (ctx < 0) {
        fprintf(stderr, "krun_create_ctx failed: %d\n", ctx);
        return 1;
    }

    /* 4 vCPUs, 4096 MiB ceiling (lazy-allocated, reclaimed via virtio-balloon) */
    if (krun_set_vm_config((uint32_t)ctx, 4, 4096) < 0) {
        fprintf(stderr, "krun_set_vm_config failed\n");
        return 1;
    }

    uint32_t mode = use_replace ? KRUN_FREE_PAGE_REPORTING_MODE_REPLACE
                                : KRUN_FREE_PAGE_REPORTING_MODE_DEFAULT;
    int32_t rc = krun_set_balloon_free_page_reporting_mode((uint32_t)ctx, mode);
    if (rc < 0) {
        fprintf(stderr, "krun_set_balloon_free_page_reporting_mode(%u) failed: %d\n", mode, rc);
        return 1;
    }

    if (krun_set_root((uint32_t)ctx, rootfs) < 0) {
        fprintf(stderr, "krun_set_root(%s) failed\n", rootfs);
        return 1;
    }

    if (strcmp(guest_mode, "bench") == 0) {
        (void)unlink(vsock_path);
        /* Direct virtio-vsock port 17440 -> host macOS Unix socket (listen=true: host connects to guest!) */
        if (krun_add_vsock_port2((uint32_t)ctx, 17440, vsock_path, true) < 0) {
            fprintf(stderr, "krun_add_vsock_port2 failed\n");
            return 1;
        }
        /* Native libkrun TSI TCP port mapping: macOS 127.0.0.1:17441 -> guest 17441 (zero virtio-net!) */
        const char *port_map[] = { "17441:17441", NULL };
        if (krun_set_port_map((uint32_t)ctx, port_map) < 0) {
            fprintf(stderr, "krun_set_port_map failed\n");
            return 1;
        }
    }

    if (strcmp(guest_mode, "dax") == 0) {
        if (krun_add_virtiofs2((uint32_t)ctx, "daxshm", "/tmp/orb_dax_dir", 64ULL * 1024 * 1024) < 0) {
            fprintf(stderr, "krun_add_virtiofs2(daxshm) failed\n");
            return 1;
        }
        const char *dax_vsock = "/tmp/orb_dax_dir/vsock-18080.sock";
        (void)unlink(dax_vsock);
        if (krun_add_vsock_port2((uint32_t)ctx, 17000 + 18080, dax_vsock, true) < 0) {
            fprintf(stderr, "krun_add_vsock_port2(35080) failed\n");
            return 1;
        }
        const char *dax_argv[] = { NULL };
        const char *dax_envp[] = { "PATH=/bin:/usr/bin", NULL };
        if (krun_set_exec((uint32_t)ctx, "/dax_guest", dax_argv, dax_envp) < 0) {
            fprintf(stderr, "krun_set_exec(/dax_guest) failed\n");
            return 1;
        }
    } else {
        const char *exec_argv[] = { guest_mode, NULL };
        const char *exec_envp[] = { "PATH=/bin:/usr/bin", NULL };
        if (krun_set_exec((uint32_t)ctx, "/guest_agent", exec_argv, exec_envp) < 0) {
            fprintf(stderr, "krun_set_exec failed\n");
            return 1;
        }
    }

    fprintf(stderr, "[orb-krun] starting microVM (4 vCPU, 4096 MiB ceiling, balloon_mode=%s, mode=%s)\n",
            use_replace ? "REPLACE" : "DEFAULT", guest_mode);
    fflush(stderr);

    rc = krun_start_enter((uint32_t)ctx);
    fprintf(stderr, "[orb-krun] exited with %d\n", rc);
    return rc == 0 ? 0 : 1;
}
