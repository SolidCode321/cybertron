"""Fake "internet" host for the CyberTron lab (stdlib only): C2 server, backup sink, cloud/NTP, resolver.

One script, several roles, chosen by flags (see lab/docker-compose.yml):
  --http PORTS   HTTP: GET returns a small JSON 'task'/'update' body, POST/PUT swallows the body
  --tcp PORTS    "HTTPS-like" raw TCP: client sends b"LAB1" + uint32 reply_size, then any upload
                 bytes, then half-closes; we reply with reply_size random bytes and close
  --udp PORTS    UDP: answer every datagram with 48 bytes (NTP-sized reply / UDP beacon ack)
  --dns MODE     UDP :53. nxdomain = rogue C2 resolver (echo the question, RCODE=3);
                 answer = benign home resolver (A/AAAA records in 100.66.0.0/24 / 2001:db8::)
  --smb PORTS    SMB-like file sink (test_v2 NAS): frames of uint32 length + data, each answered
                 with a 32-byte ack; a zero-length frame ends the session
PORTS is a comma list of PORT or IP:PORT (bind one address only, e.g. one of several aliases).
HTTP GET /blob/<name>?bytes=N[&kbps=R] streams N bytes (video segments, update images), paced at
R KiB/s when given.
Only ever reachable inside the lab networks (internal, no gateway). Logs to stdout.
"""

import argparse
import os
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


def ports(s: str) -> list[tuple[str, int]]:
    out = []
    for p in s.split(","):
        p = p.strip()
        if p:
            host, _, port = p.rpartition(":")
            out.append((host or "0.0.0.0", int(port)))
    return out


BLOCK = os.urandom(65536)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def _reply(self, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/blob"):
            self._blob()
        elif self.path.startswith("/update"):
            self._reply(b'{"latest":"4.2.1","channel":"stable","notes":"https://updates.lab/4.2.1"}')
        else:
            self._reply(b'{"task":"sleep","interval":5}')

    def _blob(self):
        q = parse_qs(urlparse(self.path).query)
        size = min(int(q.get("bytes", ["1048576"])[0]), 512 * 1024 * 1024)
        kbps = float(q.get("kbps", ["0"])[0])
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.end_headers()
        sent, t0 = 0, time.monotonic()
        try:
            while sent < size:
                n = min(len(BLOCK), size - sent)
                self.wfile.write(BLOCK[:n])
                sent += n
                if kbps > 0:
                    ahead = sent / (kbps * 1024) - (time.monotonic() - t0)
                    if ahead > 0:
                        time.sleep(ahead)
        except OSError:
            pass

    def _swallow(self):
        remaining = int(self.headers.get("Content-Length") or 0)
        got = 0
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            got += len(chunk)
            remaining -= len(chunk)
        self._reply(f'{{"stored":{got}}}'.encode())

    do_POST = _swallow  # noqa: N815
    do_PUT = _swallow  # noqa: N815

    def log_message(self, fmt, *args):
        print(f"http:{self.server.server_address[1]} {self.client_address[0]} {fmt % args}", flush=True)


def tcp_conn(conn: socket.socket, addr) -> None:
    with conn:
        conn.settimeout(120)
        try:
            hdr = b""
            while len(hdr) < 8:
                part = conn.recv(8 - len(hdr))
                if not part:
                    return
                hdr += part
            reply = min(struct.unpack(">I", hdr[4:8])[0], 4 * 1024 * 1024) if hdr[:4] == b"LAB1" else 1024
            got = 0
            while True:
                part = conn.recv(65536)
                if not part:
                    break
                got += len(part)
            conn.sendall(os.urandom(reply))
            print(f"tcp {addr[0]} up={got} down={reply}", flush=True)
        except OSError:
            pass


def smb_conn(conn: socket.socket, addr) -> None:
    """SMB-like request/response: [uint32 len][data] frames, each acked with 32 bytes."""

    def recv_exact(n: int) -> bytes | None:
        buf = b""
        while len(buf) < n:
            part = conn.recv(min(65536, n - len(buf)))
            if not part:
                return None
            buf += part
        return buf

    with conn:
        conn.settimeout(120)
        frames = got = 0
        try:
            while True:
                hdr = recv_exact(4)
                if hdr is None:
                    break
                n = struct.unpack(">I", hdr)[0]
                if n == 0:
                    break
                remaining = n
                while remaining > 0:
                    part = conn.recv(min(65536, remaining))
                    if not part:
                        raise OSError("eof")
                    remaining -= len(part)
                got += n
                frames += 1
                conn.sendall(b"\xfeSMB" + struct.pack(">II", frames, n) + bytes(20))
        except OSError:
            pass
        print(f"smb {addr[0]} frames={frames} up={got}", flush=True)


def tcp_server(hp: tuple[str, int], handler=tcp_conn) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(hp)
    srv.listen(64)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handler, args=(conn, addr), daemon=True).start()


def udp_server(hp: tuple[str, int]) -> None:
    port = hp[1]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(hp)
    n = 0
    while True:
        _, addr = sock.recvfrom(4096)
        sock.sendto(b"\x24\x02\x00\xe7" + os.urandom(44), addr)  # 48 bytes, NTP-shaped
        n += 1
        if n % 500 == 1:
            print(f"udp:{port} {addr[0]} datagrams={n}", flush=True)


def dns_server(mode: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 53))
    n = 0
    while True:
        data, addr = sock.recvfrom(4096)
        n += 1
        if len(data) < 12:
            continue
        if mode == "nxdomain":
            reply = data[:2] + b"\x81\x83" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:]
        else:
            # Parse the single question, answer A/AAAA with a stable fake address, else NOERROR/empty.
            i = 12
            while i < len(data) and data[i] != 0:
                i += data[i] + 1
            question = data[12 : i + 5]
            qtype = struct.unpack(">H", data[i + 1 : i + 3])[0] if i + 3 <= len(data) else 1
            h = sum(question) % 200 + 20
            if qtype == 1:
                rdata = bytes([100, 66, 0, h])
            elif qtype == 28:
                rdata = bytes.fromhex("20010db8000000000000000000000000")[:15] + bytes([h])
            else:
                rdata = b""
            if rdata:
                answer = b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 300, len(rdata)) + rdata
                reply = data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x01\x00\x00\x00\x00" + question + answer
            else:
                reply = data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + question
        sock.sendto(reply, addr)
        if n % 100 == 1:
            print(f"dns({mode}) {addr[0]} queries={n}", flush=True)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--http", default="")
    p.add_argument("--tcp", default="")
    p.add_argument("--udp", default="")
    p.add_argument("--dns", choices=["nxdomain", "answer"])
    p.add_argument("--smb", default="")
    a = p.parse_args()
    threads = [threading.Thread(target=tcp_server, args=(pt,), daemon=True) for pt in ports(a.tcp)]
    threads += [threading.Thread(target=tcp_server, args=(pt, smb_conn), daemon=True) for pt in ports(a.smb)]
    threads += [threading.Thread(target=udp_server, args=(pt,), daemon=True) for pt in ports(a.udp)]
    if a.dns:
        threads.append(threading.Thread(target=dns_server, args=(a.dns,), daemon=True))
    for pt in ports(a.http):
        srv = ThreadingHTTPServer(pt, Handler)
        threads.append(threading.Thread(target=srv.serve_forever, daemon=True))
    for t in threads:
        t.start()
    print(f"inet_host up: http={a.http} tcp={a.tcp} udp={a.udp} dns={a.dns} smb={a.smb}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
