# fastsock (`liborb_fastsock` + `orb-sockd`)

Zero-syscall lock-free shared-memory socket accelerator and high-concurrency C11 binary-mux socket daemon designed for **macOS Apple Silicon ↔ Linux VM / Docker containers** on top of the `RedlanceMinecraft` virtualization stack:

- **[RedlanceMinecraft/libkrun](https://github.com/RedlanceMinecraft/libkrun/tree/stable-1.19.x)** (`stable-1.19.x`) — tuned `virtio-vsock`/TSI socket buffers & IRQ batching, `virtio-balloon` `MODE_REPLACE` RAM reclamation, fixed macOS `virtio-fs -o dax` `hv_vm_map` read-faults, and atomic `mach_vm_remap` Stage-1 PTE scrubbing (fixes XNU `Hypervisor.framework` 2× `phys_footprint` double-counting).
- **[RedlanceMinecraft/krunkit](https://github.com/RedlanceMinecraft/krunkit)** (`main`) — `--free-page-reporting replace` default on macOS, graceful `SIGTERM`/`SIGINT` guest shutdown, `virtio-fs` `shmSize=<size>` DAX window support.
- **This repo (`fastsock`)**:
  - **`orb-sockd`** (~70 KB): zero-dependency C11 high-concurrency socket multiplexer & proxy:
    - **Linux:** dual event backend supporting **both `io_uring` (raw syscalls, multishot `IORING_OP_POLL_ADD`, zero-syscall batched `poller_set`/`poller_del`) and `epoll` + `splice(2)`** selectable at runtime via `-P / --poller auto|io_uring|epoll` or `ORB_POLLER` (`auto` prefers `io_uring` and falls back cleanly to `epoll`).
    - **macOS:** native `kqueue` backend.
    - **`ORBMUX v2`** 12-byte binary frame multiplexer over **`dax://<shared_file>@<doorbell_uri>`** (true cross-VM `virtio-fs -o dax` flat `MAP_SHARED` SHM ring + 1-byte `virtio-vsock` doorbell, **zero VM-exits on hot path**), `shm://` (same-OS double-mapped ring), or `vsock://` / `tcp://` / `unix://` — with 32-bit stream IDs, tight `256 KiB` credit-based per-stream flow control + `256 KiB` tunnel backpressure (zero bufferbloat), lazy `16 KiB` overflow buffers (`0` bytes allocated on normal fast-path writes), bounded slab pool (`<= 256 KiB`), and `65,536`-bucket stream hash table.
    - Also supports direct `splice(2)` forwarding, `fdpass://` (`SCM_RIGHTS` zero-hop FD handoff), and `SIGHUP` hot-reload.
  - **`liborb_fastsock.dylib` / `liborb_fastsock.so`** (~53–72 KB): transparent POSIX interposer (`DYLD_INSERT_LIBRARIES` on macOS, `LD_PRELOAD` on Linux) that upgrades unmodified TCP / `AF_UNIX` apps to a 1 MiB/direction 128B cache-line aligned lock-free SPSC ring:
    - **Cross-VM (macOS ↔ Linux VM / container):** shared file on `virtio-fs -o dax` mapped into guest Stage-2 RAM via `hv_vm_map` + `virtio-vsock` handshake & idle doorbell (`0.008%` idle CPU, zero VM-exits on hot path).
    - **Same-OS (macOS ↔ macOS, Container ↔ Container):** double-mapped lock-free ring (`shm_open` / `memfd_create`) passed via `SCM_RIGHTS`.
    - **100% graceful fallback:** if the peer does not load `liborb_fastsock` or DAX is unavailable, falls back transparently to normal OS sockets.

---

## Measured Benchmarks (Apple M4 Pro, macOS 15.8.3, 24 GiB RAM)

All benchmarks verify data integrity end-to-end.

### High-Concurrency Multiplexer (`orb-sockd` `tests/stress_10k`)

Two `orb-sockd` instances connected over a single `ORBMUX v2` tunnel while holding **30,000 simultaneous live persistent streams** (120,000 open FDs across 4 processes on one Mac) and simultaneously blasting **40,000 concurrent short-lived API requests** (`70,000` total verified streams, crossing `uint16_t`):

| Transport | Simultaneous Live Streams | Concurrent API Churn | Churn Rate | API `p50` / `p99` / `max` | Combined RAM (host + guest) | Leaks / Errors |
|---|---:|---:|---:|---:|---:|---:|
| **`orb-sockd` `dax://`** (cross-VM DAX SHM ring) | **`30,000`** (opened in `1.41 s`) | **`40,000 / 40,000`** | **`1,511,976 conn/min`** | **`0.58 / 1.39 / 7.47 ms`** | **`9.8 MiB`** (`4.9 + 5.0`) | `0 / 0` |
| `orb-sockd` `shm://` (`kqueue`) | `30,000` (opened in `1.40 s`) | `40,000 / 40,000` | **`1,506,661 conn/min`** | `0.58 / 1.44 / 18.28 ms` | **`13.7 MiB`** (`6.8 + 6.9`) | `0 / 0` |
| `orb-sockd` `tcp://` (`kqueue`) | `30,000` (opened in `1.69 s`) | `40,000 / 40,000` | **`1,539,875 conn/min`** | `0.58 / 1.25 / 3.12 ms` | **`10.3 MiB`** (`5.3 + 5.0`) | `0 / 0` |
| `orb-sockd` TCP-front (`dax://`) | `4,000` TCP + `2,000` TCP churn | `2,000 / 2,000` | **`1,077,470 conn/min`** | `0.51 / 1.48 / 2.43 ms` | **`4.8 MiB`** (`2.5 + 2.3`) | `0 / 0` |
| Direct baseline (NO bridge, NO VM) | `30,000` (opened in `0.59 s`) | `40,000 / 40,000` | `1,577,708 conn/min` | `0.53 / 1.68 / 11.88 ms` | `0 MiB` | `0 / 0` |

### Throughput & Latency (`liborb_fastsock` & `libkrun`)

| Path | Duplex Throughput | 1 KiB RPC (`p50` / `p99`) | Notes |
|---|---:|---:|---|
| `RedlanceMinecraft/libkrun` direct `virtio-vsock` | `27.92 Gbps` (`3,328 MiB/s`) | `51.5 / 62.7 µs` | Stock `libkrun 1.19.8` was `15.71 Gbps` |
| `RedlanceMinecraft/libkrun` native TSI TCP | `29.63 Gbps` (`3,533 MiB/s`) | `53.4 / 81.8 µs` | Direct host TCP ↔ guest `AF_INET` |
| **`liborb_fastsock` Cross-VM DAX (unmodified TCP client ↔ Linux VM)** | **`297.54 Gbps` (`35,470 MiB/s`)** | **`0.38 / 0.83 µs`** | `hv_vm_map` DAX ring + `vsock` doorbell (`389 µs` cold wakeup after 200 ms sleep) |
| Raw `orb_shm_ring` Cross-VM DAX (2 GiB duplex, XOR-verified) | `849.29 Gbps` (`101,243 MiB/s`) | `0.21 / 0.29 µs` (`64B: 0.12 µs`) | L2-resident 2 MiB ring across `hv_vm_map` |
| `liborb_fastsock` Container ↔ Container (unmodified HTTP/1.1) | `409.8 Gbps` | `0.67 µs` | vs `118.9 Gbps / 38.8 µs` kernel TCP |
| `liborb_fastsock` macOS ↔ macOS (unmodified HTTP/1.1) | `244–287 Gbps` | `0.96–1.08 µs` | vs `41.1 Gbps / 14.62 µs` kernel TCP; 16 idle conns = `0.008%` CPU |

> **Honest performance notes:**
> - Cross-VM `297–849 Gbps` is achieved because the 2 MiB ring stays inside the M4 Pro's 16 MiB shared L2 cache (400+ GB/s) and `hv_vm_map` maps identical physical addresses into both macOS and the Linux vCPU — zero syscalls and zero VM-exits on the hot path. Real workloads streaming cold multi-GB datasets or parsing HTTP/JSON/Protobuf will be bounded by application CPU and memory bandwidth, not the VM boundary.
> - `0.38 µs` RPC applies while active (inside the adaptive spin window); idle connections sleep in `poll()` at `0.008%` CPU and wake on the first packet via the `virtio-vsock` doorbell (`~390 µs`).
> - Cross-VM DAX requires a guest kernel built with `CONFIG_FS_DAX` and `CONFIG_VIRTIO_FS`.

---

## Build & Test

```bash
# macOS (builds orb-sockd [kqueue] + liborb_fastsock.dylib)
make

# Linux (builds orb-sockd [io_uring + epoll] + liborb_fastsock.so)
make

# Functional test suite (8 tests)
python3 tests/test_and_bench.py --mode test

# High-concurrency stress test (4k TCP + 70k total streams)
make stress

# Select Linux poller backend explicitly
./orb-sockd --poller io_uring ...
./orb-sockd --poller epoll ...
ORB_POLLER=io_uring ./orb-sockd ...

# Benchmark unmodified HTTP/1.1 binary (kernel TCP vs liborb_fastsock)
make bench-fastsock
```

---

## Usage

### `orb-sockd` (`ORBMUX v2` over cross-VM `dax://` SHM or `vsock://`)

Guest side (Linux — automatically selects `io_uring` if supported, falling back to `epoll`):

```bash
# Fastest cross-VM mode: virtio-fs -o dax SHM ring + virtio-vsock idle doorbell
# (or replace -L with `-L vsock://any:17440` when DAX is not mounted)
orb-sockd --poller auto \
  -L dax:///run/orb-dax/mux.shm@vsock://any:17440 \
  -r export:docker->unix:///var/run/docker.sock \
  -r export:wings->tcp://127.0.0.1:8443 \
  -r export:emotes->tcp://127.0.0.1:25569 \
  -r export:online-emotes->tcp://127.0.0.1:25566 \
  -r unix:///tmp/.s.PGSQL.5432?mode=0666->mux://pgsql \
  -r unix:///opt/homebrew/var/run/redis.sock?mode=0666->mux://redis
```

Host side (macOS — `kqueue`, attaches to the shared DAX file + `krunkit` vsock socket):

```bash
orb-sockd \
  -C dax:///path/to/orb-dax/mux.shm@unix:///path/to/vsock-17440.sock \
  -r unix:///path/to/docker.sock->mux://docker \
  -r tcp://127.0.0.1:8443->mux://wings \
  -r tcp://127.0.0.1:25569->mux://emotes \
  -r tcp://127.0.0.1:25566->mux://online-emotes \
  -r export:pgsql->unix:///tmp/.s.PGSQL.5432 \
  -r export:redis->unix:///opt/homebrew/var/run/redis.sock
```

### `liborb_fastsock` (Transparent SHM / Cross-VM DAX interposer)

| Variable | Default | Description |
|---|---|---|
| `ORB_POLLER` | `auto` | Linux `orb-sockd` event backend: `auto`, `io_uring`, or `epoll` |
| `ORB_FASTSOCK_DIR` | `/tmp/orb_fastsock` | Same-OS rendezvous directory (`SCM_RIGHTS` mode) |
| `ORB_FASTSOCK_DAX_DIR` | *(unset)* | Shared `virtio-fs -o dax` directory for cross-VM `hv_vm_map` rings |
| `ORB_FASTSOCK_VSOCK_BASE` | `17000` | Base `AF_VSOCK` port (`vsock_port = base + tcp_port`) |
| `ORB_FASTSOCK_SPIN` | `65536` | Adaptive spin iterations before sleeping in `poll(-1)` (`0` = pure interrupt mode) |
| `ORB_FASTSOCK_DEBUG` | `0` | Set to `1` to log socket upgrades and fallbacks to `stderr` |

## Architecture & Research Notes

See [RESEARCH.md](RESEARCH.md) for deep-dive architectural analysis, eBPF `SOCKMAP` experiments (`bpf/sockmap_redir.bpf.c`), and microVM prototypes (`krun-proto/`).
