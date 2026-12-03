#!/usr/bin/env python3
"""
Comprehensive functional test suite for orb-sockd:
  1. Direct AF_UNIX -> AF_UNIX (16 MiB SHA-256 integrity + half-close SHUT_WR)
  2. Zero-hop fdpass:// (SCM_RIGHTS FD handoff — proxy exits data path)
  3. Bidirectional ORBMUX v1 tunnel (host->guest AND guest->host over 1 connection)
  4. Half-close (SHUT_WR <-> MUX_FRAME_FIN) over ORBMUX v1
  5. 64 concurrent mixed streams (bulk + tiny RPCs) over 1 ORBMUX v1 tunnel (flow control)
  6. Control socket (stats/routes/ping) + SIGHUP zero-downtime hot-reload
"""

import array
import argparse
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

BIN = str(Path(__file__).resolve().parent.parent / "orb-sockd")


def wait_sock(path: str, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise TimeoutError(f"socket did not appear: {path}")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    got = 0
    while got < n:
        d = sock.recv(min(65536, n - got))
        if not d:
            raise EOFError(f"unexpected EOF after {got}/{n} bytes")
        chunks.append(d)
        got += len(d)
    return b"".join(chunks)


def start_unix_echo_server(path: str, mode: str = "echo"):
    """mode='echo' echoes back immediately; mode='halfclose' reads until EOF then replies."""
    if os.path.exists(path):
        os.unlink(path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(256)
    stop = threading.Event()

    def handle(conn: socket.socket):
        try:
            if mode == "halfclose":
                buf = bytearray()
                while True:
                    d = conn.recv(65536)
                    if not d:
                        break
                    buf.extend(d)
                digest = hashlib.sha256(buf).hexdigest().encode("ascii")
                conn.sendall(digest)
                conn.shutdown(socket.SHUT_WR)
            else:
                while True:
                    d = conn.recv(65536)
                    if not d:
                        break
                    conn.sendall(d)
        except OSError as e:
            print(f"[echo-server:{mode}] OSError: {e!r}", file=sys.stderr, flush=True)
        finally:
            conn.close()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            c.setblocking(True)
            threading.Thread(target=handle, args=(c,), daemon=True).start()
        srv.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return stop, t


def ctl_query(ctl_path: str, cmd: str) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(ctl_path)
    s.sendall((cmd + "\n").encode())
    out = []
    while True:
        d = s.recv(4096)
        if not d:
            break
        out.append(d)
    s.close()
    return b"".join(out).decode()


def run_tests():
    with tempfile.TemporaryDirectory(prefix="orbsock_") as td:
        backend_echo = os.path.join(td, "be_echo.sock")
        backend_hc = os.path.join(td, "be_hc.sock")
        host_backend = os.path.join(td, "host_be.sock")

        s1, _ = start_unix_echo_server(backend_echo, "echo")
        s2, _ = start_unix_echo_server(backend_hc, "halfclose")
        s3, _ = start_unix_echo_server(host_backend, "echo")

        # Pick an ephemeral free TCP port for ORBMUX v1 tunnel
        tmp_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp_tcp.bind(("127.0.0.1", 0))
        mux_port = tmp_tcp.getsockname()[1]
        tmp_tcp.close()

        host_conf = os.path.join(td, "host.conf")
        guest_conf = os.path.join(td, "guest.conf")
        host_ctl = os.path.join(td, "host_ctl.sock")
        guest_ctl = os.path.join(td, "guest_ctl.sock")

        direct_in = os.path.join(td, "direct_in.sock")
        direct_hc = os.path.join(td, "direct_hc.sock")
        fdpass_in = os.path.join(td, "fdpass_in.sock")
        mux_guest_to_host = os.path.join(td, "mux_g2h.sock")
        mux_host_to_guest = os.path.join(td, "mux_h2g.sock")
        mux_hc_in = os.path.join(td, "mux_hc.sock")
        hot_added = os.path.join(td, "hot_added.sock")

        with open(host_conf, "w") as f:
            f.write(
                f"export:host-svc -> unix://{host_backend}\n"
                f"from-guest@unix://{mux_host_to_guest}?mode=0660 -> mux://guest-echo\n"
                f"from-guest-hc@unix://{mux_hc_in}?mode=0660 -> mux://guest-hc\n"
            )

        with open(guest_conf, "w") as f:
            f.write(
                f"direct-echo@unix://{direct_in}?mode=0666 -> unix://{backend_echo}\n"
                f"direct-hc@unix://{direct_hc}?mode=0666 -> unix://{backend_hc}\n"
                f"zero-hop@fdpass://{fdpass_in}?mode=0666 -> unix://{backend_echo}\n"
                f"export:guest-echo -> unix://{backend_echo}\n"
                f"export:guest-hc -> unix://{backend_hc}\n"
                f"to-host@unix://{mux_guest_to_host}?mode=0666 -> mux://host-svc\n"
            )

        p_host = subprocess.Popen(
            [BIN, "--mux-listen", f"tcp://127.0.0.1:{mux_port}", "-c", host_conf, "-s", host_ctl],
            stderr=subprocess.PIPE,
        )
        p_guest = subprocess.Popen(
            [BIN, "--mux-connect", f"tcp://127.0.0.1:{mux_port}", "-c", guest_conf, "-s", guest_ctl],
            stderr=subprocess.PIPE,
        )

        try:
            for p in (host_ctl, guest_ctl, direct_in, direct_hc, fdpass_in,
                      mux_guest_to_host, mux_host_to_guest, mux_hc_in):
                wait_sock(p)

            # Wait briefly for ORBMUX v1 tunnel handshake
            for _ in range(50):
                st = json.loads(ctl_query(guest_ctl, "stats"))
                if st.get("mux_connected"):
                    break
                time.sleep(0.05)
            assert st["mux_connected"], f"ORBMUX tunnel did not connect: {st}"
            print("[PASS] 0. ORBMUX v1 single persistent tunnel connected")

            # Test 1: Direct AF_UNIX -> AF_UNIX 8 MiB SHA-256 integrity
            payload = os.urandom(8 * 1024 * 1024)
            expected_sha = hashlib.sha256(payload).hexdigest()
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(direct_in)
            res = {}

            def reader():
                got = recv_exact(c, len(payload))
                res["sha"] = hashlib.sha256(got).hexdigest()

            rt = threading.Thread(target=reader)
            rt.start()
            c.sendall(payload)
            rt.join()
            c.close()
            assert res["sha"] == expected_sha, "direct unix SHA mismatch"
            print("[PASS] 1. Direct AF_UNIX -> AF_UNIX 8 MiB SHA-256 verified")

            # Test 2: Half-close (SHUT_WR) on Direct route
            msg = os.urandom(256 * 1024)
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(direct_hc)
            c.sendall(msg)
            c.shutdown(socket.SHUT_WR)
            got_digest = recv_exact(c, 64).decode("ascii")
            c.close()
            assert got_digest == hashlib.sha256(msg).hexdigest(), "direct half-close mismatch"
            print("[PASS] 2. Direct route half-close (SHUT_WR) verified")

            # Test 3: Zero-Hop SCM_RIGHTS FD-handoff (fdpass://)
            broker = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            broker.connect(fdpass_in)
            fds = array.array("i")
            ack, ancdata, _, _ = broker.recvmsg(16, socket.CMSG_LEN(fds.itemsize))
            broker.close()
            assert ack == b"O", f"unexpected fdpass ack: {ack!r}"
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
            assert len(fds) == 1, f"expected 1 passed FD, got {len(fds)}"
            direct_fd_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM, fileno=fds[0])
            direct_fd_sock.setblocking(True)
            test_blob = b"zero-hop-direct-kernel-socket" * 1000
            direct_fd_sock.sendall(test_blob)
            assert recv_exact(direct_fd_sock, len(test_blob)) == test_blob
            direct_fd_sock.close()
            print("[PASS] 3. Zero-hop fdpass:// (SCM_RIGHTS FD handoff) verified")

            # Test 4: Bidirectional ORBMUX v1 (guest->host AND host->guest on 1 tunnel!)
            for label, spath in [("guest->host", mux_guest_to_host), ("host->guest", mux_host_to_guest)]:
                blob = os.urandom(2 * 1024 * 1024)
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(spath)
                out = {}

                def rdr():
                    out["data"] = recv_exact(s, len(blob))

                t = threading.Thread(target=rdr)
                t.start()
                s.sendall(blob)
                t.join()
                s.close()
                assert out["data"] == blob, f"mux {label} data mismatch"
            print("[PASS] 4. Bidirectional ORBMUX v1 (host<->guest over 1 tunnel) 2+2 MiB verified")

            # Test 5: Half-close (SHUT_WR <-> MUX_FRAME_FIN) over ORBMUX v1
            hc_blob = os.urandom(512 * 1024)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(mux_hc_in)
            s.sendall(hc_blob)
            s.shutdown(socket.SHUT_WR)
            got_digest = recv_exact(s, 64).decode("ascii")
            s.close()
            assert got_digest == hashlib.sha256(hc_blob).hexdigest(), "mux half-close mismatch"
            print("[PASS] 5. ORBMUX v1 half-close (SHUT_WR <-> MUX_FRAME_FIN) verified")

            # Test 6: 64 concurrent mixed streams (bulk + tiny RPCs) over 1 ORBMUX v1 tunnel
            errors = []

            def worker(idx: int):
                try:
                    spath = mux_host_to_guest if (idx % 2 == 0) else mux_guest_to_host
                    size = (1024 * 1024) if (idx % 8 == 0) else 4096
                    data = os.urandom(size)
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.connect(spath)
                    got = []

                    def rd():
                        got.append(recv_exact(s, size))

                    rt = threading.Thread(target=rd)
                    rt.start()
                    s.sendall(data)
                    rt.join()
                    s.close()
                    if got[0] != data:
                        errors.append(f"worker {idx} mismatch")
                except Exception as exc:
                    errors.append(f"worker {idx}: {exc}")

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(64)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert not errors, f"concurrent mux errors: {errors[:5]}"
            print("[PASS] 6. 64 concurrent mixed streams over 1 ORBMUX v1 tunnel verified")

            # Test 7: SIGHUP zero-downtime hot-reload + control stats
            with open(guest_conf, "a") as f:
                f.write(f"hot@unix://{hot_added}?mode=0666 -> unix://{backend_echo}\n")
            p_guest.send_signal(signal.SIGHUP)
            wait_sock(hot_added)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(hot_added)
            s.sendall(b"hot-reload-ok")
            assert recv_exact(s, 13) == b"hot-reload-ok"
            s.close()

            for _ in range(50):
                gstats = json.loads(ctl_query(guest_ctl, "stats"))
                hstats = json.loads(ctl_query(host_ctl, "stats"))
                if gstats["active_conns"] == 0 and gstats["active_mux_streams"] == 0 and hstats["active_mux_streams"] == 0:
                    break
                time.sleep(0.02)
            assert gstats["fdpass_handoffs"] == 1
            assert gstats["active_conns"] == 0 and gstats["active_mux_streams"] == 0, f"guest leak: {gstats}"
            assert hstats["active_mux_streams"] == 0, f"host leak: {hstats}"
            assert ctl_query(guest_ctl, "ping").strip() == "pong"
            print(f"[PASS] 7. SIGHUP hot-reload & control stats verified: guest={gstats}")

            # Test 8: ORBMUX v2 over shm:// Double-Mapped Lock-Free Ring (0 TCP!)
            shm_doorbell = os.path.join(td, "shm_doorbell.sock")
            shm_in = os.path.join(td, "shm_in.sock")
            shm_ctl = os.path.join(td, "shm_ctl.sock")
            p_ssrv = subprocess.Popen(
                [BIN, "--mux-listen", f"shm://{shm_doorbell}", "-r", f"export:echo->unix://{backend_echo}"],
                stderr=subprocess.PIPE,
            )
            wait_sock(shm_doorbell)
            p_scli = subprocess.Popen(
                [BIN, "--mux-connect", f"shm://{shm_doorbell}", "-r", f"unix://{shm_in}->mux://echo", "-s", shm_ctl],
                stderr=subprocess.PIPE,
            )
            try:
                wait_sock(shm_in)
                wait_sock(shm_ctl)
                for _ in range(50):
                    sst = json.loads(ctl_query(shm_ctl, "stats"))
                    if sst.get("mux_connected"):
                        break
                    time.sleep(0.05)
                assert sst["mux_connected"] and sst["mux_transport"] == "shm-double-ring", f"bad shm stats: {sst}"

                shm_errs = []

                def shm_worker(idx: int):
                    try:
                        sz = 512 * 1024 if idx % 4 == 0 else 4096
                        blob = os.urandom(sz)
                        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        s.connect(shm_in)
                        res_b = []

                        def rd():
                            res_b.append(recv_exact(s, sz))

                        t = threading.Thread(target=rd)
                        t.start()
                        s.sendall(blob)
                        t.join()
                        s.close()
                        if res_b[0] != blob:
                            shm_errs.append(f"shm worker {idx} mismatch")
                    except Exception as exc:
                        shm_errs.append(f"shm worker {idx}: {exc}")

                sthr = [threading.Thread(target=shm_worker, args=(i,)) for i in range(32)]
                for t in sthr:
                    t.start()
                for t in sthr:
                    t.join()
                assert not shm_errs, f"shm mux errors: {shm_errs[:5]}"
                print("[PASS] 8. ORBMUX v2 over shm:// double-mapped lock-free ring (32 concurrent streams) verified")
            finally:
                p_scli.terminate()
                p_ssrv.terminate()
                p_scli.wait(timeout=3)
                p_ssrv.wait(timeout=3)

        finally:
            p_guest.terminate()
            p_host.terminate()
            p_guest.wait(timeout=3)
            p_host.wait(timeout=3)
            s1.set()
            s2.set()
            s3.set()

    print("\nALL 8 FUNCTIONAL & STRESS TESTS PASSED!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["test", "bench"], default="test")
    args = parser.parse_args()
    if args.mode == "test":
        run_tests()
    else:
        bench_bin = Path(__file__).resolve().parent / "bench_native"
        subprocess.run([str(bench_bin), BIN], check=True)
