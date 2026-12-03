# fastsock (`liborb_fastsock` + `orb-sockd`)

Zero-syscall lock-free shared-memory socket accelerator and minimal C11 socket proxy designed for **macOS Apple Silicon ↔ Linux VM / Docker containers** on top of the `RedlanceMinecraft` virtualization stack:

- **[RedlanceMinecraft/libkrun](https://github.com/RedlanceMinecraft/libkrun/tree/stable-1.19.x)** (`stable-1.19.x`) — tuned `virtio-vsock`/TSI socket buffers & IRQ batching, `virtio-balloon` `MODE_REPLACE` RAM reclamation, fixed macOS `virtio-fs -o dax` `hv_vm_map` read-faults.
- **[RedlanceMinecraft/krunkit](https://github.com/RedlanceMinecraft/krunkit)** (`main`) — `--free-page-reporting replace` default on macOS, graceful `SIGTERM`/`SIGINT` guest shutdown, `virtio-fs` `shmSize=<size>` DAX window support.
- **[RedlanceMinecraft/lima](https://github.com/RedlanceMinecraft/lima)** (`master`) — enables `--free-page-reporting replace`, 2 MiB socket tuning on `GuestAgentConn`/`portfwd`, automatic `orb-dax` `virtio-fs` DAX mount (`/run/orb-dax`) and `LIMA_FASTSOCK_PORTS` vsock doorbell wiring.
- **This repo (`fastsock`)**:
  - **`liborb_fastsock.dylib` / `liborb_fastsock.so`** (~53–72 KB): transparent POSIX interposer (`DYLD_INSERT_LIBRARIES` on macOS, `LD_PRELOAD` on Linux) that upgrades unmodified TCP / `AF_UNIX` apps to a 1 MiB/direction 128B cache-line aligned lock-free SPSC ring:
    - **Cross-VM (macOS ↔ Linux VM / container):** shared file on `virtio-fs -o dax` mapped into guest Stage-2 RAM via `hv_vm_map` + `virtio-vsock` handshake & idle doorbell (`0%` idle CPU, zero VM-exits on hot path).
    - **Same-OS (macOS ↔ macOS, Container ↔ Container):** double-mapped lock-free ring (`shm_open` / `memfd_create`) passed via `SCM_RIGHTS`.
    - **100% graceful fallback:** if the peer does not load `liborb_fastsock` or DAX is unavailable, falls back transparently to normal OS sockets.
  - **`orb-sockd`** (~70 KB): zero-dependency C11 socket proxy (`kqueue` on macOS, `epoll` + `splice(2)` on Linux, `ORBMUX v2` over TCP or `shm://`, `fdpass://` `SCM_RIGHTS` handoff, `SIGHUP` hot-reload).

---

## Measured Benchmarks (Apple M4 Pro, macOS 15.8.3, 24 GiB RAM)

All benchmarks verify data integrity end-to-end.

| Path | Duplex Throughput | 1 KiB RPC (`p50` / `p99`) | Notes |
|---|---:|---:|---|
| Stock Colima (`krunkit` / `vz`) TCP | `3.23–3.53 Gbps` | `206–273 µs` | No RAM reclamation (`3968M` stuck) |
| `RedlanceMinecraft` Lima auto `portfwd` (TCP) | `7.64 Gbps` (`911 MiB/s`) | `143.2 / 186.2 µs` | Real RAM reclaim (`2609M → 606M`) |
| `RedlanceMinecraft/libkrun` direct `virtio-vsock` | `27.92 Gbps` (`3,328 MiB/s`) | `51.5 / 62.7 µs` | Stock `libkrun 1.19.8` was `15.71 Gbps` |
| `RedlanceMinecraft/libkrun` native TSI TCP | `29.63 Gbps` (`3,533 MiB/s`) | `53.4 / 81.8 µs` | Direct host TCP ↔ guest `AF_INET` |
| **`liborb_fastsock` Cross-VM DAX (unmodified TCP client ↔ Linux VM)** | **`297.54 Gbps` (`35,470 MiB/s`)** | **`0.38 / 0.83 µs`** | `hv_vm_map` DAX ring + `vsock` doorbell (`389 µs` cold wakeup after 200 ms sleep) |
| Raw `orb_shm_ring` Cross-VM DAX (2 GiB duplex, XOR-verified) | `849.29 Gbps` (`101,243 MiB/s`) | `0.21 / 0.29 µs` (`64B: 0.12 µs`) | L2-resident 2 MiB ring across `hv_vm_map` |
| `liborb_fastsock` Container ↔ Container (unmodified HTTP/1.1) | `409.8 Gbps` | `0.67 µs` | vs `118.9 Gbps / 38.8 µs` kernel TCP |
| `liborb_fastsock` macOS ↔ macOS (unmodified HTTP/1.1) | `244–287 Gbps` | `0.96–1.08 µs` | vs `41.1 Gbps / 14.62 µs` kernel TCP; 16 idle conns = `0.008%` CPU |

> **Honest performance notes:**
> - Cross-VM `297–849 Gbps` is achieved because the 2 MiB ring stays inside the M4 Pro's 16 MiB shared L2 cache (400+ GB/s) and `hv_vm_map` maps identical physical addresses into both macOS and the Linux vCPU — zero syscalls and zero VM-exits on the hot path. Real workloads streaming cold multi-GB datasets or parsing HTTP/JSON/Protobuf will be bounded by application CPU and LPDDR5X bandwidth (~273 GB/s), not the VM boundary.
> - `0.38 µs` RPC applies while active (inside the adaptive spin window); idle connections sleep in `poll()` at `0%` CPU and wake on the first packet via the `virtio-vsock` doorbell (`~390 µs`).
> - Cross-VM DAX requires a guest kernel built with `CONFIG_FS_DAX` and `CONFIG_VIRTIO_FS` (`libkrunfw 5.6.4` includes both).

---

## Build

```bash
# macOS (builds orb-sockd + liborb_fastsock.dylib)
make

# Linux / inside container (builds orb-sockd + liborb_fastsock.so)
make

# Run full orb-sockd functional & stress test suite (8 tests)
python3 tests/test_and_bench.py

# Benchmark unmodified HTTP/1.1 binary (kernel TCP vs liborb_fastsock)
make bench-fastsock
```

---

## Using with the Full `RedlanceMinecraft` Stack (macOS ↔ Linux VM / Docker)

### 1. Start Lima VM with `krunkit` + DAX + `fastsock` vsock ports

Using our forks of `libkrun` (`stable-1.19.x`), `krunkit` (`main`), and `lima` (`master`):

```bash
# Expose guest TCP ports 8080 and 5432 for cross-VM fastsock DAX upgrade
export LIMA_FASTSOCK_PORTS="8080,5432"
export LIMA_FASTSOCK_SHM_SIZE="256M"   # virtual DAX window size (default 256M)

limactl start --name=docker --vm-type=krunkit --mount-type=virtiofs --cpus=4 --memory=8 template:docker
```

`lima-driver-krunkit` automatically:
1. Enables `--free-page-reporting replace` so freed guest RAM returns to macOS XNU.
2. Attaches `--device virtio-fs,sharedDir=~/.lima/docker/fastsock,mountTag=orb-dax,shmSize=256M` and mounts it inside Linux at `/run/orb-dax` (`-o dax`).
3. Exposes `virtio-vsock` doorbells at `~/.lima/docker/fastsock/vsock-<port>.sock` → guest `AF_VSOCK` port `17000 + <port>`.

### 2. Run unmodified server inside a Linux container

```bash
docker run --rm \
  -p 8080:8080 \
  -v /run/orb-dax:/run/orb-dax \
  -v /path/to/liborb_fastsock.so:/usr/local/lib/liborb_fastsock.so:ro \
  -e ORB_FASTSOCK_DAX_DIR=/run/orb-dax \
  -e LD_PRELOAD=/usr/local/lib/liborb_fastsock.so \
  your-app
```

### 3. Run unmodified client on macOS

```bash
ORB_FASTSOCK_DAX_DIR="$HOME/.lima/docker/fastsock" \
DYLD_INSERT_LIBRARIES="/path/to/liborb_fastsock.dylib" \
  your-macos-client 127.0.0.1:8080
```

Set `ORB_FASTSOCK_DEBUG=1` to verify upgrade logs (`upgraded fd=... via cross-VM DAX ...`).

---

## Environment Variables (`liborb_fastsock`)

| Variable | Default | Description |
|---|---|---|
| `ORB_FASTSOCK_DIR` | `/tmp/orb_fastsock` | Same-OS rendezvous directory (`SCM_RIGHTS` mode) |
| `ORB_FASTSOCK_DAX_DIR` | *(unset)* | Shared `virtio-fs -o dax` directory for cross-VM `hv_vm_map` rings |
| `ORB_FASTSOCK_VSOCK_BASE` | `17000` | Base `AF_VSOCK` port (`vsock_port = base + tcp_port`) |
| `ORB_FASTSOCK_SPIN` | `65536` | Adaptive spin iterations before sleeping in `poll(-1)` (`0` = pure interrupt mode) |
| `ORB_FASTSOCK_DEBUG` | `0` | Set to `1` to log socket upgrades and fallbacks to `stderr` |

## Architecture & Research Notes

See [RESEARCH.md](RESEARCH.md) for deep-dive architectural analysis, eBPF `SOCKMAP` experiments (`bpf/sockmap_redir.bpf.c`), and microVM prototypes (`krun-proto/`).
