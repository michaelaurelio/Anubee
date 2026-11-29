#!/usr/bin/env python3
# Self-asserting tests for fakenet (fake internet: answers, logs, forwards nothing).
# Run: python3 tools/detonate/test_fakenet.py  (no pytest dependency)
import io
import json
import os
import random
import re
import socket
import struct
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from anubee_host import fakenet  # noqa: E402

checks = 0
failures = 0
IP = "192.0.2.1"
REAL_STDOUT = sys.stdout
sys.stdout = io.StringIO()      # fakenet echoes every log line to stdout; keep `make test` quiet


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}", file=REAL_STDOUT)


def query(name, qtype, tid=0x1234, flags=0x0100):
    q = struct.pack(">HHHHHH", tid, flags, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", qtype, 1)


def client_hello(sni):
    host = sni.encode()
    sn = struct.pack(">BH", 0, len(host)) + host
    sn_list = struct.pack(">H", len(sn)) + sn
    ext = struct.pack(">HH", 0, len(sn_list)) + sn_list
    exts = struct.pack(">H", len(ext)) + ext
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", 2) + b"\x13\x01"
            + b"\x01\x00" + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def test_a_query_answers_bind_ip():
    r = fakenet.dns_answer(query("example.test", 1), IP)
    tid, flags, qd, an = struct.unpack(">HHHH", r[:8])
    check(tid == 0x1234 and flags == 0x8180 and qd == 1 and an == 1, "A header")
    check(r.endswith(socket.inet_aton(IP)), "A answer is bind ip")


def test_aaaa_query_empty_answer():
    r = fakenet.dns_answer(query("example.test", 28), IP)
    check(len(r) > 12, "AAAA gets a response")
    check(struct.unpack(">H", r[6:8])[0] == 0, "AAAA has zero answers")


def test_truncated_query_no_crash():
    q = query("example.test", 1)
    for n in range(len(q)):
        r = fakenet.dns_answer(q[:n], IP)
        check(r == b"" or isinstance(r, bytes), f"truncated at {n}")
    check(fakenet.dns_answer(q[:5], IP) == b"", "short packet -> empty")
    resp = struct.pack(">H", 1) + struct.pack(">H", 0x8180) + q[4:]
    check(fakenet.dns_answer(resp, IP) == b"", "a response packet is never answered")


def test_sni_parsed():
    check(fakenet.parse_sni(client_hello("host.example.test")) == "host.example.test", "sni")
    check(fakenet.parse_sni(b"GET / HTTP/1.1\r\n\r\n") is None, "non-TLS -> None")


def test_fuzz_never_raises():
    rnd = random.Random(1234)
    seeds = [query("a.b.test", 1), client_hello("x.test"), b""]
    ok = True
    for i in range(500):
        if i % 2:
            data = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 300)))
        else:
            s = rnd.choice(seeds)
            data = s[:rnd.randrange(0, len(s) + 1)]
            if data and rnd.random() < 0.5:
                b = bytearray(data)
                b[rnd.randrange(len(b))] = rnd.randrange(256)
                data = bytes(b)
        try:
            r = fakenet.dns_answer(data, IP)
            s_ = fakenet.parse_sni(data)
            ok = ok and isinstance(r, bytes) and (s_ is None or isinstance(s_, str))
        except Exception as e:  # noqa: BLE001
            ok = False
            print(f"  raised on {data!r}: {e!r}")
    check(ok, "500 fuzz inputs, no exception")


def test_log_lines_stay_one_line():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "f.jsonl")
        fakenet.log(path, "dns", name="a\nb\r\x00\x1b[2Jc d", qtype=1)
        raw = open(path, "rb").read()
    check(raw.count(b"\n") == 1 and raw.endswith(b"\n"), "exactly one line")
    check(b"\r" not in raw and b"\x00" not in raw and b"\x1b" not in raw, "no raw control bytes")
    rec = json.loads(raw)
    check(rec["name"].startswith("a\nb") and rec["kind"] == "dns", "round-trips")


def test_source_makes_no_outbound_connection():
    src = open(fakenet.__file__.replace(".pyc", ".py"), encoding="utf-8").read()
    code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
    for pat in (r"create_connection", r"\burllib\b", r"http\.client", r"\.connect\(",
                r"\.connect_ex\(", r"\brequests\b"):
        check(not re.search(pat, code), f"module must not use {pat}")


def test_listens_only_on_bind_ip():
    bound = []

    class Rec:
        def __init__(self, addr, handler):
            bound.append(addr)
            self.log_path = None

        def serve_forever(self):
            pass

    old = (fakenet.UDPServer, fakenet.TCPServer)
    fakenet.UDPServer = fakenet.TCPServer = Rec
    try:
        with tempfile.TemporaryDirectory() as d:
            fakenet.serve(IP, os.path.join(d, "l"), block=False)
    finally:
        fakenet.UDPServer, fakenet.TCPServer = old
    check(len(bound) == 3, f"three listeners, got {bound}")
    check(all(a[0] == IP for a in bound), f"all bound to bind ip: {bound}")
    check(sorted(a[1] for a in bound) == [5300, 8080, 8443], "ports 5300/8080/8443")
    check(not any(a[0] in ("", "0.0.0.0", "::") for a in bound), "never wildcard")


def test_live_handlers_log_and_survive_hostile_input():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        servers = fakenet.serve("127.0.0.1", path, block=False, ports=(0, 0, 0))
        udp, http, tls = servers
        try:
            hp = http.server_address[1]
            c = socket.create_connection(("127.0.0.1", hp), timeout=5)
            c.sendall(b"GET /generate_204 HTTP/1.1\r\nHost: ev\x00il\r\nContent-Length: zzz\r\n\r\n")
            resp = c.recv(200)
            c.close()
            check(resp.startswith(b"HTTP/1.1 204"), "204 reply even with bad content-length")
            c = socket.create_connection(("127.0.0.1", tls.server_address[1]), timeout=5)
            c.sendall(client_hello("sni.example.test"))
            c.close()
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(5)
            u.sendto(b"\xff\xff\xff", ("127.0.0.1", udp.server_address[1]))
            u.sendto(query("q.example.test", 1), ("127.0.0.1", udp.server_address[1]))
            check(u.recv(512).endswith(socket.inet_aton("127.0.0.1")), "dns reply over udp")
            u.close()
            for _ in range(50):
                kinds = [json.loads(l)["kind"] for l in open(path)]
                if {"http", "tls", "dns"} <= set(kinds):
                    break
                time.sleep(0.1)
            check({"http", "tls", "dns"} <= set(kinds), f"logged kinds {kinds}")
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()


def _wait(cond, secs=5):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


def _stop(servers):
    for s in servers:
        s.shutdown()
        s.server_close()


def test_concurrency_cap_sheds_and_counts():
    import io
    import contextlib
    n = 4
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        with contextlib.redirect_stdout(io.StringIO()):
            servers = fakenet.serve("127.0.0.1", path, block=False, ports=(0, 0, 0), max_conns=n)
            held = []
            try:
                port = servers[1].server_address[1]
                for _ in range(n + 5):
                    held.append(socket.create_connection(("127.0.0.1", port), timeout=5))
                    time.sleep(0.05)
                lim = servers[1].limiter
                check(_wait(lambda: lim.shed == 5), f"exactly 5 shed, got {lim.shed}")
                recs = [json.loads(l) for l in open(path)]
                sheds = [r for r in recs if r["kind"] == "shed"]
                check(len(sheds) >= 1 and sheds[0]["count"] == 1, "first drop writes a shed record")
                lim.report()
                recs = [json.loads(l) for l in open(path)]
                check([r for r in recs if r["kind"] == "shed"][-1]["count"] == 5, "total reported")
            finally:
                for c in held:
                    c.close()
                _stop(servers)
        check(_wait(lambda: lim.active == 0), "slots released after clients close")


def test_permit_released_when_the_handler_thread_cannot_start():
    import contextlib
    with tempfile.TemporaryDirectory() as d:
        with contextlib.redirect_stdout(io.StringIO()):
            servers = fakenet.serve("127.0.0.1", os.path.join(d, "l"), block=False, ports=(0, 0, 0), max_conns=2)
            try:
                srv = servers[1]
                real_start = threading.Thread.start

                def boom(self):
                    if "process_request" in repr(getattr(self, "_target", "")):
                        raise RuntimeError("can't start new thread")
                    return real_start(self)
                threading.Thread.start = boom
                try:
                    for _ in range(5):          # more failures than permits: a leak would shed from the 3rd on
                        a, b = socket.socketpair()
                        try:
                            srv.process_request(a, ("127.0.0.1", 1))
                        except RuntimeError:
                            pass
                        b.close()
                finally:
                    threading.Thread.start = real_start
                check(srv.limiter.active == 0 and srv.limiter.shed == 0,
                      f"permits returned: active={srv.limiter.active} shed={srv.limiter.shed}")
            finally:
                _stop(servers)


def test_udp_cap_sheds():
    import io
    import contextlib
    with tempfile.TemporaryDirectory() as d:
        with contextlib.redirect_stdout(io.StringIO()):
            servers = fakenet.serve("127.0.0.1", os.path.join(d, "l"), block=False,
                                    ports=(0, 0, 0), max_conns=0)
            try:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.sendto(query("a.test", 1), ("127.0.0.1", servers[0].server_address[1]))
                check(_wait(lambda: servers[0].limiter.shed == 1), "udp datagram shed when full")
                u.close()
            finally:
                _stop(servers)


def test_log_survives_write_errors():
    import io
    import contextlib
    if not os.path.exists("/dev/full"):
        return
    out, err = io.StringIO(), io.StringIO()
    before = fakenet.log_failures
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        fakenet.log("/dev/full", "dns", name="x", qtype=1)
        fakenet.log("/dev/full", "dns", name="y", qtype=1)
    check(fakenet.log_failures == before + 2, "failures counted")
    check(out.getvalue().count("\n") == 2, "line still printed to stdout")
    check(err.getvalue().count("\n") <= 1, "stderr warns at most once per process")
    with tempfile.TemporaryDirectory() as d:
        servers = fakenet.serve("127.0.0.1", "/dev/full", block=False, ports=(0, 0, 0))
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                c = socket.create_connection(("127.0.0.1", servers[1].server_address[1]), timeout=5)
                c.sendall(b"GET /generate_204 HTTP/1.1\r\nHost: h\r\n\r\n")
                resp = c.recv(100)
                c.close()
            check(resp.startswith(b"HTTP/1.1 204"), "http still replies when log fails")
        finally:
            _stop(servers)


def test_wildcard_bind_refused():
    import subprocess
    for ip in ("", "0.0.0.0", "::"):
        try:
            fakenet.serve(ip, "x.jsonl", block=False, ports=(0, 0, 0))
            check(False, f"serve({ip!r}) must refuse")
        except ValueError:
            check(True, "refused")
    r = subprocess.run([sys.executable, fakenet.__file__, "0.0.0.0", "x.jsonl"],
                       capture_output=True, timeout=20)
    check(r.returncode == 2, f"cli exit 2, got {r.returncode}")


def test_windows_socket_options():
    class FakeSock:
        def __init__(self):
            self.opts = []

        def setsockopt(self, lvl, opt, val):
            self.opts.append(opt)

    old = (os.name, sys.platform)
    try:
        os.name, sys.platform = "nt", "win32"
        s = FakeSock()
        fakenet._set_bind_options(s, tcp=True)
        check(socket.SO_REUSEADDR not in s.opts and len(s.opts) == 1, "windows: exclusive only")
        os.name, sys.platform = "posix", "linux"
        s = FakeSock()
        fakenet._set_bind_options(s, tcp=True)
        check(s.opts == [socket.SO_REUSEADDR], "posix tcp: SO_REUSEADDR")
        s = FakeSock()
        fakenet._set_bind_options(s, tcp=False)
        check(s.opts == [], "posix udp: no option")
    finally:
        os.name, sys.platform = old


def test_logged_fields_truncated():
    import io
    import contextlib
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.jsonl")
        with contextlib.redirect_stdout(io.StringIO()):
            servers = fakenet.serve("127.0.0.1", path, block=False, ports=(0, 0, 0))
            try:
                c = socket.create_connection(("127.0.0.1", servers[1].server_address[1]), timeout=5)
                c.sendall(b"GET /" + b"p" * 5000 + b" HTTP/1.1\r\nHost: " + b"h" * 5000
                          + b"\r\nUser-Agent: " + b"u" * 5000 + b"\r\n\r\n")
                c.recv(100)
                c.close()
                _wait(lambda: os.path.exists(path) and '"http"' in open(path).read())
            finally:
                _stop(servers)
        rec = [json.loads(l) for l in open(path) if '"http"' in l][0]
    check(len(rec["path"]) == 2048 and len(rec["host"]) == 2048 and len(rec["ua"]) == 2048, "2048 cap")


for name, fn in sorted(globals().items()):
    if name.startswith("test_") and callable(fn):
        fn()

check(_wait(lambda: threading.active_count() == 1, 10), f"no server threads left: {threading.enumerate()}")
sys.stdout = REAL_STDOUT
print(f"{checks - failures}/{checks} checks passed")
sys.exit(1 if failures else 0)
