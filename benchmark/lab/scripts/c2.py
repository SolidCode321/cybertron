"""Fake command-and-control / exfiltration sink for the CyberTron lab (stdlib only).

HTTP on :80 - GET /beacon returns a fake 'task', POST /upload swallows the body.
UDP on :53  - answers every DNS query with NXDOMAIN-ish reply (enough for the DNS-tunnel scenario).
Every request is logged to stdout (docker logs cybertron-lab-c2-1).
"""

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def _reply(self, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self._reply(b'{"task":"sleep","interval":5}')

    def do_POST(self):  # noqa: N802
        remaining = int(self.headers.get("Content-Length") or 0)
        got = 0
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            got += len(chunk)
            remaining -= len(chunk)
        self._reply(f'{{"stored":{got}}}'.encode())

    def log_message(self, fmt, *args):
        print(f"c2-http {self.client_address[0]} {fmt % args}", flush=True)


def dns_server() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 53))
    n = 0
    while True:
        data, addr = sock.recvfrom(4096)
        n += 1
        if len(data) >= 12:
            # Echo the question back with QR=1, RCODE=3 (NXDOMAIN), no answers.
            reply = data[:2] + b"\x81\x83" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:]
            sock.sendto(reply, addr)
        if n % 100 == 1:
            print(f"c2-dns {addr[0]} queries={n}", flush=True)


if __name__ == "__main__":
    threading.Thread(target=dns_server, daemon=True).start()
    print("c2 listening on :80 (http) and :53/udp (dns)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
