#!/usr/bin/env python3
"""Multi-process tuned macOS client for NakedKV high-connection (up to 1M) benchmarks.

Usage:
    python3 tools/bench_multi_1m.py [target_total] [num_workers]

Examples:
    python3 tools/bench_multi_1m.py 250000 4
    python3 tools/bench_multi_1m.py 500000 4
    python3 tools/bench_multi_1m.py 1000000 4
"""
import errno
import multiprocessing as mp
import resource
import select
import socket
import struct
import subprocess
import sys
import time

HOST = "192.168.50.2"
PORT = 6379
MAX_INFLIGHT_PER_WORKER = 96  # 4 * 96 = 384 (under Max_Half_Open_Syns=512)
MAX_ACTIVE_PER_WORKER = 32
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


def get_port_budget_per_ip():
    try:
        out = subprocess.check_output(
            ["sysctl", "-n", "net.inet.ip.portrange.first", "net.inet.ip.portrange.last"]
        ).decode().split()
        first, last = int(out[0]), int(out[1])
        return max(1000, (last - first + 1) - 1500)
    except Exception:
        return 14_000


def detect_src_ips():
    out = subprocess.check_output(["ifconfig", "en0"]).decode(errors="ignore")
    ips = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet 192.168.50."):
            ips.append(line.split()[1])
    return sorted(set(ips))


def sweep_cmd(conns, cmd_list, expect_list, max_active=MAX_ACTIVE_PER_WORKER):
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
            for fd in [f for f, st in inflight.items() if now - st[1] > 5.0]:
                poller.unregister(fd)
                inflight.pop(fd, None)
                timeouts += 1
    el = time.perf_counter() - t0
    lats.sort()
    p50 = lats[len(lats) // 2] if lats else 0.0
    p99 = lats[int(len(lats) * 0.99)] if lats else 0.0
    return ok, errs, timeouts, bad, el, p50, p99


def worker_main(wid, target, src_ips, max_per_ip, barrier_open, barrier_set, out_q):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = min(hard, max(soft, target + 4096))
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except Exception:
        pass

    conns = []
    open_err = auth_err = 0
    enobufs_hit = False
    per_ip_used = [0] * len(src_ips)
    ip_idx = 0

    def next_ip():
        nonlocal ip_idx
        for _ in range(len(src_ips)):
            if per_ip_used[ip_idx] < max_per_ip:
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

    while (launched < target and not enobufs_hit) or pending:
        while (
            launched < target
            and not enobufs_hit
            and len(pending) < MAX_INFLIGHT_PER_WORKER
            and (open_err + auth_err) < 500
        ):
            src = next_ip()
            if src is None:
                launched = target
                break
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            except OSError as e:
                open_err += 1
                if e.errno == errno.ENOBUFS:
                    enobufs_hit = True
                    print(f"  [W{wid}] client ENOBUFS at {len(conns):,} conns", flush=True)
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
            except OSError as e:
                open_err += 1
                s.close()
                if e.errno == errno.ENOBUFS:
                    enobufs_hit = True
                    print(f"  [W{wid}] client ENOBUFS at {len(conns):,} conns", flush=True)
                    break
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
                f"  [W{wid}] {len(conns):7,}/{target:,} in {time.perf_counter()-t0:5.1f}s "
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
            for fd in [f for f, st in pending.items() if now - st[2] > 5.0]:
                st = pending.pop(fd)
                poller.unregister(fd)
                if st[1] == 0:
                    open_err += 1
                else:
                    auth_err += 1
                st[0].close()

    open_s = time.perf_counter() - t0
    try:
        barrier_open.wait(timeout=600)
    except Exception:
        pass

    s_ok, s_err, s_to, s_bad, s_el, s_p50, s_p99 = sweep_cmd(
        conns, SET_CMDS, [b"+OK\r\n"] * NUM_KEYS
    )
    try:
        barrier_set.wait(timeout=300)
    except Exception:
        pass

    g_ok, g_err, g_to, g_bad, g_el, g_p50, g_p99 = sweep_cmd(
        conns, GET_CMDS, EXP_VALS
    )

    # Pace RST closes (~16K/s per worker max) so the NIC RX ring never drops them
    tc = time.perf_counter()
    for i, s in enumerate(conns):
        try:
            s.close()
        except Exception:
            pass
        if (i + 1) % 64 == 0:
            time.sleep(0.012)
    close_s = time.perf_counter() - tc

    out_q.put(
        {
            "wid": wid,
            "opened": len(conns),
            "open_err": open_err,
            "auth_err": auth_err,
            "open_s": open_s,
            "enobufs": enobufs_hit,
            "set": (s_ok, s_err, s_to, s_bad, s_el, s_p50, s_p99),
            "get": (g_ok, g_err, g_to, g_bad, g_el, g_p50, g_p99),
            "close_s": close_s,
        }
    )


def main():
    total_target = int(sys.argv[1]) if len(sys.argv) > 1 else 250_000
    num_workers = int(sys.argv[2]) if len(sys.argv) > 2 else 4

    src_ips = detect_src_ips()
    if not src_ips:
        print("ERROR: No 192.168.50.x addresses found on en0!", flush=True)
        sys.exit(1)

    max_per_ip = get_port_budget_per_ip()
    total_cap = len(src_ips) * max_per_ip
    print(
        f"=== Multi-Client Benchmark: target={total_target:,}, workers={num_workers}, "
        f"ips={len(src_ips)}, ~{max_per_ip:,} ports/IP (~{total_cap:,} total) ===",
        flush=True,
    )
    if total_cap < total_target:
        print(f"WARNING: only ~{total_cap:,} client ports available!", flush=True)

    # Partition source IPs cleanly across workers (zero collisions)
    ip_slices = [src_ips[w::num_workers] for w in range(num_workers)]
    per_worker = total_target // num_workers
    rem = total_target % num_workers

    barrier_open = mp.Barrier(num_workers)
    barrier_set = mp.Barrier(num_workers)
    out_q = mp.Queue()

    t_start = time.perf_counter()
    procs = []
    for w in range(num_workers):
        wt = per_worker + (1 if w < rem else 0)
        p = mp.Process(
            target=worker_main,
            args=(w, wt, ip_slices[w], max_per_ip, barrier_open, barrier_set, out_q),
        )
        p.start()
        procs.append(p)

    results = [out_q.get() for _ in range(num_workers)]
    for p in procs:
        p.join()
    wall_s = time.perf_counter() - t_start

    results.sort(key=lambda r: r["wid"])
    tot_open = sum(r["opened"] for r in results)
    tot_oerr = sum(r["open_err"] for r in results)
    tot_aerr = sum(r["auth_err"] for r in results)
    max_open_s = max(r["open_s"] for r in results)
    enobufs = any(r["enobufs"] for r in results)

    s_ok = sum(r["set"][0] for r in results)
    s_err = sum(r["set"][1] for r in results)
    s_to = sum(r["set"][2] for r in results)
    s_bad = sum(r["set"][3] for r in results)
    s_el = max(r["set"][4] for r in results)

    g_ok = sum(r["get"][0] for r in results)
    g_err = sum(r["get"][1] for r in results)
    g_to = sum(r["get"][2] for r in results)
    g_bad = sum(r["get"][3] for r in results)
    g_el = max(r["get"][4] for r in results)

    print("\n=== AGGREGATE SUMMARY ===", flush=True)
    print(
        f"  [OPEN+AUTH] {tot_open:7,}/{total_target:,} in {max_open_s:6.2f}s "
        f"({tot_open/max(0.01, max_open_s):7,.0f} conn/s | open_err={tot_oerr}, auth_err={tot_aerr}"
        f"{', CLIENT ENOBUFS' if enobufs else ''})",
        flush=True,
    )
    print(
        f"  [SET (all)] {s_ok:7,}/{tot_open:,} ok in {s_el:5.2f}s ({s_ok/max(0.01, s_el):7,.0f} ops/s "
        f"| err={s_err} to={s_to} bad={s_bad})",
        flush=True,
    )
    print(
        f"  [GET (all)] {g_ok:7,}/{tot_open:,} ok in {g_el:5.2f}s ({g_ok/max(0.01, g_el):7,.0f} ops/s "
        f"| err={g_err} to={g_to} bad={g_bad})",
        flush=True,
    )
    print(f"  [WALL TIME] {wall_s:.2f}s", flush=True)


if __name__ == "__main__":
    main()
