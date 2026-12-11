"""Small client helpers shared by the lab traffic scripts (stdlib only)."""

import os
import socket
import struct
import time
import urllib.request


def tcp_exchange(host: str, port: int, upload: int, reply: int, rate_kbps: float = 0.0,
                 timeout: float = 30.0) -> int:
    """One "HTTPS-like" TCP session with inet_host.py --tcp: upload N bytes, receive `reply` bytes.

    rate_kbps > 0 paces the upload (64 KiB writes). Returns bytes received.
    """
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(b"LAB1" + struct.pack(">I", reply))
        sent, block = 0, 65536
        t0 = time.monotonic()
        while sent < upload:
            n = min(block, upload - sent)
            s.sendall(os.urandom(n))
            sent += n
            if rate_kbps > 0:
                ahead = sent / (rate_kbps * 1024) - (time.monotonic() - t0)
                if ahead > 0:
                    time.sleep(ahead)
        s.shutdown(socket.SHUT_WR)
        got = 0
        while True:
            part = s.recv(65536)
            if not part:
                break
            got += len(part)
        return got


def udp_exchange(host: str, port: int, payload: bytes, timeout: float = 2.0) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(payload, (host, port))
        try:
            s.recvfrom(4096)
            return True
        except OSError:
            return False


def http(url: str, data: bytes | None = None, headers: dict | None = None, timeout: float = 30.0) -> bytes:
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET",
                                 headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def dns_query(qid: int, name: str, qtype: int) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)


def jittered(rng, interval: float, jitter: float) -> float:
    """interval +- jitter (a fraction, e.g. 0.2 = +-20 %), uniformly."""
    return max(0.2, interval * (1 + rng.uniform(-jitter, jitter)))


def icmp_checksum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def icmp_echo(ident: int, seq: int, payload: bytes) -> bytes:
    """An ICMP echo request (type 8) with the given payload, for a SOCK_RAW/IPPROTO_ICMP socket."""
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    return struct.pack("!BBHHH", 8, 0, icmp_checksum(hdr + payload), ident, seq) + payload
