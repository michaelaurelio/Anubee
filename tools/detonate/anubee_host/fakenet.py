"""Fake internet for the malware-lab phone (stdlib only, Windows or Linux).

Listens on the hotspot address only:
  UDP 5300  DNS: every A query answers with BIND_IP; other types get an empty answer
  TCP 8080  HTTP (and any other plain TCP): logs the request, replies 204/200
  TCP 8443  TLS: logs the ClientHello's server name, then closes
The phone's iptables rules redirect its DNS/TCP here (lab-net.sh). Nothing is
forwarded anywhere and this module never opens an outbound connection; it only
logs and answers with fixed replies. Everything it receives is hostile.

Run: python3 fakenet.py BIND_IP LOG
"""
import ipaddress
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time

MAX_READ = 64 * 1024     # most bytes read from one connection
IO_TIMEOUT = 10          # seconds per recv
CONN_DEADLINE = 30       # seconds for a whole connection (slow-drip clients)
MAX_CONNS = 256          # concurrent handlers across all listeners; extra clients are shed
FIELD_MAX = 2048         # logged path/host/ua are cut to this many characters
_lock = threading.Lock()
log_failures = 0         # log lines that could not be written to the file


def log(log_path, kind, **kw):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "kind": kind, **kw}
    line = json.dumps(rec, ensure_ascii=True)   # escapes newlines and control chars
    global log_failures
    with _lock:
        try:
            with open(log_path, "a", encoding="ascii") as f:
                f.write(line + "\n")
        except OSError as e:
            log_failures += 1
            if log_failures == 1:
                try:
                    print(f"fakenet: cannot write log {log_path!r}: {e}; lines go to stdout only",
                          file=sys.stderr, flush=True)
                except (OSError, ValueError):
                    pass
        try:
            print(line, flush=True)
        except (OSError, ValueError):
            pass


def _dns_name(pkt, off):
    labels = []
    while off < len(pkt):
        n = pkt[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0:
            return ".".join(labels), off + 2
        labels.append(pkt[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    raise ValueError("truncated name")


def dns_parse(query):
    """(tid, name, qtype, question_bytes) for a well-formed standard query, else None."""
    try:
        tid, flags, _qd = struct.unpack(">HHH", query[:6])
        if flags & 0x8000:                       # a response, not a query: never answer
            return None
        name, end = _dns_name(query, 12)
        if end + 4 > len(query):
            return None
        qtype = struct.unpack(">H", query[end:end + 2])[0]
        return tid, name, qtype, query[12:end + 4]
    except Exception:
        return None


def dns_answer(query, bind_ip):
    """Reply bytes for a DNS query, or b'' when it is not a usable query. Never raises."""
    try:
        parsed = dns_parse(query)
        if parsed is None:
            return b""
        tid, _name, qtype, question = parsed
        answer = b""
        if qtype == 1:
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(bind_ip)
        hdr = struct.pack(">HHHHHH", tid, 0x8180, 1, 1 if answer else 0, 0, 0)
        return hdr + question + answer
    except Exception:
        return b""


def parse_sni(client_hello):
    """Server name from a TLS ClientHello, or None. Never raises."""
    data = client_hello
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9 + 2 + 32
        p += 1 + data[p]                                  # session id
        p += 2 + struct.unpack(">H", data[p:p + 2])[0]    # cipher suites
        p += 1 + data[p]                                  # compression
        end = p + 2 + struct.unpack(">H", data[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            et, el = struct.unpack(">HH", data[p:p + 4])
            if et == 0:
                n = struct.unpack(">H", data[p + 7:p + 9])[0]
                return data[p + 9:p + 9 + n].decode("ascii", "replace")
            p += 4 + el
    except Exception:
        pass
    return None


class Limiter:
    """Caps concurrent handlers; counts what it sheds so silence never hides drops."""

    def __init__(self, n, log_path):
        self.n = n
        self.log_path = log_path
        self.shed = 0
        self.active = 0
        self._lk = threading.Lock()

    def acquire(self):
        with self._lk:
            if self.active >= self.n:
                self.shed += 1
                first = self.shed == 1
                count = self.shed
            else:
                self.active += 1
                return True
        if first:
            log(self.log_path, "shed", count=count, limit=self.n)
        return False

    def release(self):
        with self._lk:
            self.active -= 1

    def report(self):
        log(self.log_path, "shed", count=self.shed, limit=self.n, final=True)


def _set_bind_options(sock, tcp):
    if sys.platform == "win32" or os.name == "nt":
        # Windows SO_REUSEADDR lets another process steal the port; use the exclusive form
        sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", -5), 1)
    elif tcp:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)


class _Bounded:
    daemon_threads = True
    allow_reuse_address = False      # handled in server_bind per platform
    limiter = None

    def server_bind(self):
        _set_bind_options(self.socket, isinstance(self, socketserver.TCPServer)
                          and self.socket_type == socket.SOCK_STREAM)
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()

    def process_request(self, request, client_address):
        if self.limiter is not None and not self.limiter.acquire():
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # the handler thread never started (Thread.start failed), so nothing else will free the permit
            if self.limiter is not None:
                self.limiter.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            if self.limiter is not None:
                self.limiter.release()


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        pkt, sock = self.request
        parsed = dns_parse(pkt)
        reply = dns_answer(pkt, self.server.bind_ip)
        if parsed is None or not reply:
            return
        try:
            sock.sendto(reply, self.client_address)
        except OSError:
            return
        log(self.server.log_path, "dns", src=self.client_address[0], name=parsed[1], qtype=parsed[2])


def _recv_capped(s, stop=None):
    """Read until `stop(buf)` or MAX_READ bytes, EOF, timeout or deadline."""
    s.settimeout(IO_TIMEOUT)
    buf = b""
    end = time.monotonic() + CONN_DEADLINE
    try:
        while True:
            if len(buf) >= MAX_READ or time.monotonic() >= end or (stop and buf and stop(buf)):
                break
            chunk = s.recv(min(16384, MAX_READ - len(buf)))
            if not chunk:
                break
            buf += chunk
    except OSError:
        pass
    return buf


class TLS(socketserver.BaseRequestHandler):
    def handle(self):
        data = _recv_capped(self.request, stop=lambda b: True)   # one read: the ClientHello arrives in the first segment(s)
        log(self.server.log_path, "tls", src=self.client_address[0], sni=parse_sni(data), bytes=len(data))


class HTTP(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        buf = _recv_capped(s, stop=lambda b: b"\r\n\r\n" in b)
        head, _, body = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        first = lines[0].split(" ")
        if len(first) < 3 or not first[2].startswith("HTTP/"):
            log(self.server.log_path, "tcp", src=self.client_address[0], bytes=len(buf), first=buf[:64].hex())
            return
        method, path = first[0], " ".join(first[1:-1])
        hdrs = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
        try:
            want = max(0, int(hdrs.get("content-length", "0") or 0))
        except ValueError:
            want = 0
        want = min(want, MAX_READ - len(buf))
        if len(body) < want:
            body += _recv_capped(s, stop=lambda b: len(body) + len(b) >= want)
        log(self.server.log_path, "http", src=self.client_address[0], method=method, host=(hdrs.get("host") or "")[:FIELD_MAX] or None,
            path=path[:FIELD_MAX], ua=(hdrs.get("user-agent") or "")[:FIELD_MAX] or None, body_len=len(body), body=body[:512].decode("latin-1"))
        if path.endswith("generate_204"):
            reply = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        else:
            reply = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
        try:
            s.sendall(reply)
        except OSError:
            pass


class TCPServer(_Bounded, socketserver.ThreadingTCPServer):
    pass


class UDPServer(_Bounded, socketserver.ThreadingUDPServer):
    pass


def _check_bind(bind_ip):
    try:
        wildcard = bind_ip == "" or ipaddress.ip_address(bind_ip).is_unspecified
    except ValueError:
        wildcard = False
    if wildcard:
        raise ValueError("refusing wildcard bind %r: give the hotspot address" % (bind_ip,))


def serve(bind_ip, log_path, block=True, ports=(5300, 8080, 8443), max_conns=MAX_CONNS):
    """Start the three listeners on bind_ip only. block=False returns the servers."""
    _check_bind(bind_ip)
    limiter = Limiter(max_conns, log_path)
    dns_p, http_p, tls_p = ports
    servers = [UDPServer((bind_ip, dns_p), DNS), TCPServer((bind_ip, http_p), HTTP),
               TCPServer((bind_ip, tls_p), TLS)]
    for srv in servers:
        srv.bind_ip = bind_ip
        srv.log_path = log_path
        srv.limiter = limiter
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    log(log_path, "start", bind=bind_ip)
    if not block:
        return servers
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    limiter.report()
    return servers


if __name__ == "__main__":
    try:
        serve(sys.argv[1] if len(sys.argv) > 1 else "192.168.137.1",
              sys.argv[2] if len(sys.argv) > 2 else "fakenet.jsonl")
    except ValueError as e:
        print("fakenet: %s" % e, file=sys.stderr)
        sys.exit(2)
