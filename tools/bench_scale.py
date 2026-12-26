#!/usr/bin/env python3
"""Bare-metal NakedKV high-connection authenticated SET/GET benchmark."""
import errno
import resource
import select
import socket
import struct
import sys
import time

HOST = "192.168.50.2"
PORT = 6379
TARGET = int(sys.argv[1]) if len(sys.argv) > 1 else 250_000
MAX_PER_IP = 14_000
MAX_INFLIGHT = 384
MAX_ACTIVE = 64
NUM_KEYS = 32

AUTH_CMD = b"*3\r\n$4\r\nAUTH\r\n$1\r\n1\r\n$5\r\nt1_rw\r\n"
RST_LINGER = struct.pack("ii", 1, 0)


def resp(*parts):
    out = f"*{len(parts)}\r\n".encode()
    for p in parts:
        b = p.encode() if isinstance(p, str) else p
        out += f"${len(b)}\r\n".encode() + b + b"\r\n"
    return out


SET_CMDS = [resp("SET", f"k:{i:02d}", f"v_{i:02d}_payload_ok") for i in range(NUM_KEYS)]
GET_CMDS = [resp("GET", f"k:{i:02d}") for i in range(NUM_KEYS)]
EXP_VALS = [f"$15\r\nv_{i:02d}_payload_ok\r\n".encode() for i in range(NUM_KEYS)]


def detect_src_ips():
    import subprocess
    out = subprocess.check_output(["ifconfig", "en0"]).decode(errors="ignore")
    ips = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet 192.168.50."):
            ips.append(line.split()[1])
    return sorted(ips)


def sweep_cmd(label, conns, cmd_list, expect_list, max_active=MAX_ACTIVE):
    n = len(conns)
    poller = select.poll()
    inflight = {}
    next_i = 0
    ok = errs = timeouts = bad = 0
    lats = []
    t0 = time.perf_counter()
    last_to = t0
    while next_i < n or inflight:
        while next_i < n and len(inflight) < max_active:
            idx = next_i
            next_i += 1
            s = conns[idx]
            ki = idx % NUM_KEYS
            try:
                s.sendall(cmd_list[ki])
                fd = s.fileno()
                inflight[fd] = [s, time.perf_counter(), b"", expect_list[ki]]
                poller.register(fd, select.POLLIN)
            except OSError:
                errs += 1
        if not inflight:
            continue
        events = poller.poll(5)
        now = time.perf_counter()
        for fd, _ in events:
            st = inflight.get(fd)
            if st is None:
                continue
            s, start_t, buf, exp = st
            try:
                chunk = s.recv(256)
            except BlockingIOError:
                continue
            except OSError:
                poller.unregister(fd)
                inflight.pop(fd, None)
                errs += 1
                continue
            if not chunk:
                poller.unregister(fd)
                inflight.pop(fd, None)
                errs += 1
                continue
            buf += chunk
            if buf == exp:
                poller.unregister(fd)
                inflight.pop(fd, None)
                ok += 1
                lats.append((now - start_t) * 1e6)
            elif len(buf) >= len(exp):
                poller.unregister(fd)
                inflight.pop(fd, None)
                bad += 1
            else:
                st[2] = buf
        if inflight and now - last_to > 0.5:
            last_to = now
            for fd in [f for f, st in inflight.items() if now - st[1] > 3.0]:
                poller.unregister(fd)
                inflight.pop(fd, None)
                timeouts += 1
    el = time.perf_counter() - t0
    lats.sort()
    p50 = lats[len(lats) // 2] if lats else 0
    p95 = lats[int(len(lats) * 0.95)] if lats else 0
    p99 = lats[int(len(lats) * 0.99)] if lats else 0
    mn = lats[0] if lats else 0
    mx = lats[-1] if lats else 0
    print(
        f"  [{label:16s}] ok={ok:7d}/{n} err={errs} to={timeouts} bad={bad} "
        f"| {el:5.2f}s ({ok/el:7,.0f} ops/s) "
        f"| min={mn:4.0f} p50={p50:4.0f} p95={p95:4.0f} p99={p99:4.0f} max={mx:5.0f} us",
        flush=True,
    )


def main():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = min(hard, max(soft, TARGET + 4096))
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except Exception as e:
        print(f"rlimit note: {e}")

    src_ips = detect_src_ips()
    cap = len(src_ips) * MAX_PER_IP
    print(f"=== {TARGET:,} Authenticated Live Connections ({len(src_ips)} IPs, ~{cap:,} client ports) ===", flush=True)
    if cap < TARGET:
        print(f"WARNING: only ~{cap:,} client ports available for {TARGET:,} target!", flush=True)

    conns = []
    open_err = auth_err = 0
    per_ip_used = [0] * len(src_ips)
    ip_idx = 0

    def next_ip():
        nonlocal ip_idx
        for _ in range(len(src_ips)):
            if per_ip_used[ip_idx] < MAX_PER_IP:
                ip = src_ips[ip_idx]
                per_ip_used[ip_idx] += 1
                ip_idx = (ip_idx + 1) % len(src_ips)
                return ip
            ip_idx = (ip_idx + 1) % len(src_ips)
        return None

    poller = select.poll()
    pending = {}
    launched = 0
    last_rep = 0
    t0 = time.perf_counter()
    last_to = t0

    while launched < TARGET or pending:
        while launched < TARGET and len(pending) < MAX_INFLIGHT and (open_err + auth_err) < 500:
            src = next_ip()
            if src is None:
                break
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            except OSError as e:
                print(f"  client socket limit hit at {len(conns):,} conns: {e}", flush=True)
                open_err += 1
                if e.errno == errno.ENOBUFS:
                    launched = TARGET
                    break
                continue
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RST_LINGER)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.bind((src, 0))
                s.setblocking(False)
                err = s.connect_ex((HOST, PORT))
            except OSError:
                open_err += 1
                s.close()
                continue
            launched += 1
            now = time.perf_counter()
            fd = s.fileno()
            if err == 0:
                try:
                    s.sendall(AUTH_CMD)
                    pending[fd] = [s, 1, now, b""]
                    poller.register(fd, select.POLLIN)
                except OSError:
                    auth_err += 1
                    s.close()
            elif err in (errno.EINPROGRESS, errno.EALREADY):
                pending[fd] = [s, 0, now, b""]
                poller.register(fd, select.POLLOUT)
            else:
                open_err += 1
                s.close()

        if len(conns) - last_rep >= 25_000:
            last_rep = len(conns)
            print(
                f"  progress: {len(conns):7d}/{TARGET} in {time.perf_counter()-t0:6.2f}s "
                f"(open_err={open_err}, auth_err={auth_err})",
                flush=True,
            )

        if not pending:
            if (open_err + auth_err) >= 500:
                break
            continue

        for fd, _ in poller.poll(2):
            st = pending.get(fd)
            if st is None:
                continue
            s, phase, _, buf = st
            if phase == 0:
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                    poller.unregister(fd)
                    pending.pop(fd, None)
                    open_err += 1
                    s.close()
                    continue
                try:
                    s.sendall(AUTH_CMD)
                except OSError:
                    poller.unregister(fd)
                    pending.pop(fd, None)
                    auth_err += 1
                    s.close()
                    continue
                st[1] = 1
                st[2] = time.perf_counter()
                poller.modify(fd, select.POLLIN)
            else:
                try:
                    chunk = s.recv(128)
                except BlockingIOError:
                    continue
                except OSError:
                    poller.unregister(fd)
                    pending.pop(fd, None)
                    auth_err += 1
                    s.close()
                    continue
                if not chunk:
                    poller.unregister(fd)
                    pending.pop(fd, None)
                    auth_err += 1
                    s.close()
                    continue
                buf += chunk
                if buf == b"+OK\r\n":
                    poller.unregister(fd)
                    pending.pop(fd, None)
                    conns.append(s)
                elif len(buf) >= 5 or b"\r\n" in buf:
                    poller.unregister(fd)
                    pending.pop(fd, None)
                    auth_err += 1
                    s.close()
                else:
                    st[3] = buf

        now = time.perf_counter()
        if pending and now - last_to > 0.5:
            last_to = now
            for fd in [f for f, st in pending.items() if now - st[2] > 3.0]:
                st = pending.pop(fd)
                poller.unregister(fd)
                if st[1] == 0:
                    open_err += 1
                else:
                    auth_err += 1
                st[0].close()

    el = time.perf_counter() - t0
    print(
        f"  [OPEN+AUTH       ] {len(conns):7d}/{TARGET} in {el:6.2f}s "
        f"({len(conns)/el:6,.0f} conn/s | open_err={open_err}, auth_err={auth_err})",
        flush=True,
    )
    sweep_cmd("SET (all)", conns, SET_CMDS, [b"+OK\r\n"] * NUM_KEYS)
    sweep_cmd("GET (all)", conns, GET_CMDS, EXP_VALS)
    tc = time.perf_counter()
    for s in conns:
        try:
            s.close()
        except Exception:
            pass
    print(f"  [CLOSE (RST)     ] {len(conns):7d} sockets in {time.perf_counter()-tc:.2f}s", flush=True)


if __name__ == "__main__":
    main()
