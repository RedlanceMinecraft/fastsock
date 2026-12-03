/*
 * krun-proto/guest_agent.c — Static Linux ARM64 PID-1 agent inside libkrun microVM
 *
 * Modes:
 *   memtest — allocates & dirties 2000 MiB via mmap(), holds 3s, munmap()s & holds 5s
 *             so virtio-balloon free-page reporting returns all 2 MiB blocks to macOS XNU!
 *   bench   — serves fast 256 KiB echo simultaneously on:
 *               1) AF_VSOCK port 17440 (direct virtio-vsock via krun_add_vsock_port2)
 *               2) AF_INET  port 17441 (native libkrun TSI, zero virtio-net!)
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/vm_sockets.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static int write_full(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static void *echo_worker(void *arg) {
    int fd = (int)(intptr_t)arg;
    uint8_t *buf = malloc(256 * 1024);
    for (;;) {
        ssize_t r = read(fd, buf, 256 * 1024);
        if (r <= 0) break;
        if (write_full(fd, buf, (size_t)r) < 0) break;
    }
    free(buf);
    close(fd);
    return NULL;
}

static void *vsock_server_thread(void *arg) {
    (void)arg;
    int sfd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("guest socket(AF_VSOCK)");
        return NULL;
    }
    struct sockaddr_vm svm = {0};
    svm.svm_family = AF_VSOCK;
    svm.svm_cid = VMADDR_CID_ANY;
    svm.svm_port = 17440;
    if (bind(sfd, (struct sockaddr *)&svm, sizeof(svm)) < 0 || listen(sfd, 64) < 0) {
        perror("guest bind/listen(AF_VSOCK)");
        close(sfd);
        return NULL;
    }
    printf("GUEST_VSOCK_READY\n");
    fflush(stdout);
    for (;;) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) continue;
        pthread_t th;
        pthread_create(&th, NULL, echo_worker, (void *)(intptr_t)cfd);
        pthread_detach(th);
    }
    return NULL;
}

static void *tsi_tcp_server_thread(void *arg) {
    (void)arg;
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("guest socket(AF_INET)");
        return NULL;
    }
    int one = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    sin.sin_port = htons(17441);
    if (bind(sfd, (struct sockaddr *)&sin, sizeof(sin)) < 0 || listen(sfd, 64) < 0) {
        perror("guest bind/listen(AF_INET)");
        close(sfd);
        return NULL;
    }
    printf("GUEST_TSI_READY\n");
    fflush(stdout);
    for (;;) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) continue;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        pthread_t th;
        pthread_create(&th, NULL, echo_worker, (void *)(intptr_t)cfd);
        pthread_detach(th);
    }
    return NULL;
}

static void run_memtest(void) {
    printf("GUEST_IDLE\n");
    fflush(stdout);
    sleep(2);

    const size_t SZ = 2000ULL * 1024ULL * 1024ULL;
    uint8_t *p = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        perror("guest mmap 2000 MiB");
        exit(1);
    }
    /* Touch every 4 KiB page so all 2000 MiB are truly backed by physical host RAM */
    for (size_t off = 0; off < SZ; off += 4096) {
        p[off] = (uint8_t)((off >> 12) & 0xFF);
    }
    printf("GUEST_PEAK_2000M\n");
    fflush(stdout);
    sleep(3);

    munmap(p, SZ);
    printf("GUEST_FREED_2000M\n");
    fflush(stdout);
    sleep(5);
    printf("GUEST_DONE\n");
    fflush(stdout);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    const char *mode = (argc >= 2) ? argv[1] : "memtest";

    if (strcmp(mode, "memtest") == 0) {
        run_memtest();
        return 0;
    }

    pthread_t t1, t2;
    pthread_create(&t1, NULL, vsock_server_thread, NULL);
    pthread_create(&t2, NULL, tsi_tcp_server_thread, NULL);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    return 0;
}
