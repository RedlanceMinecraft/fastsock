// SPDX-License-Identifier: MIT
/*
 * bpf/sockmap_redir.bpf.c — True Kernel-Bypass Zero-Copy Container<->Container Socket Proxy
 *
 * Attaches to the Linux VM's cgroup v2 (`sock_ops`) and socket verdict (`sk_msg`).
 * When ANY two unmodified containers (including Go, Rust, static, FROM scratch!)
 * communicate over TCP inside the shared Linux VM, this eBPF program redirects
 * sk_msg buffers directly from sender's TX queue to receiver's RX queue inside the kernel,
 * completely bypassing TCP segmentation, IP routing, iptables, veth, and Linux bridge!
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct sock_key {
    __u32 sip4;
    __u32 dip4;
    __u32 sport;
    __u32 dport;
};

struct {
    __uint(type, BPF_MAP_TYPE_SOCKHASH);
    __uint(max_entries, 65536);
    __type(key, struct sock_key);
    __type(value, __u32);
} sock_hash SEC(".maps");

/* Counter map: [0]=sock_hash updates, [1]=redirected msgs, [2]=fallback msgs */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

static __always_inline void bump_stat(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&stats_map, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

static __always_inline void extract_key_ops(struct bpf_sock_ops *ops, struct sock_key *key) {
    key->sip4  = ops->local_ip4;
    key->dip4  = ops->remote_ip4;
    key->sport = ops->local_port;
    key->dport = bpf_ntohl(ops->remote_port);
}

static __always_inline void extract_key_msg(struct sk_msg_md *msg, struct sock_key *key) {
    /* Lookup peer's reversed 4-tuple */
    key->sip4  = msg->remote_ip4;
    key->dip4  = msg->local_ip4;
    key->sport = bpf_ntohl(msg->remote_port);
    key->dport = msg->local_port;
}

SEC("sockops")
int orb_sock_ops(struct bpf_sock_ops *skops) {
    if (skops->family != 2 /* AF_INET */) {
        return 1;
    }
    if (skops->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB ||
        skops->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB) {
        struct sock_key key = {};
        extract_key_ops(skops, &key);
        if (bpf_sock_hash_update(skops, &sock_hash, &key, BPF_ANY) == 0) {
            bump_stat(0);
        }
    }
    return 1;
}

SEC("sk_msg")
int orb_sk_msg(struct sk_msg_md *msg) {
    if (msg->family != 2 /* AF_INET */) {
        return SK_PASS;
    }
    struct sock_key key = {};
    extract_key_msg(msg, &key);
    long rc = bpf_msg_redirect_hash(msg, &sock_hash, &key, BPF_F_INGRESS);
    if (rc == SK_PASS) {
        bump_stat(1);
    } else {
        bump_stat(2);
    }
    return SK_PASS; /* Never drop non-local / external traffic on sock_hash miss! */
}

char LICENSE[] SEC("license") = "MIT";
