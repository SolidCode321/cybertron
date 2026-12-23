import contextlib
import json
import socket
import ssl
from types import SimpleNamespace

from cybertron_agent import dnsnames
from cybertron_agent.connflows import conntable_flows
from cybertron_agent.dnsnames import NameMap
from cybertron_agent.winsni import SniReader, parse_sni

ME, CDN = "10.0.0.2", "151.101.0.223"


def hello(host: str | None) -> bytes:
    """A real ClientHello from the ssl module."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = host is not None
    out = ssl.MemoryBIO()
    conn = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=host)
    with contextlib.suppress(ssl.SSLWantReadError):
        conn.do_handshake()
    return out.read()


def packet(data: bytes, sport: int, src: str = ME, dst: str = CDN) -> bytes:
    ip = b"\x45" + bytes(8) + b"\x06" + bytes(2) + socket.inet_aton(src) + socket.inet_aton(dst)
    return ip + sport.to_bytes(2, "big") + b"\x01\xbb" + bytes(8) + b"\x50" + bytes(7) + data


def test_reads_sni_from_a_real_hello():
    assert parse_sni(hello("www.Example.com")) == "www.example.com"
    assert parse_sni(hello(None)) is None
    h = hello("www.example.com")
    assert all(parse_sni(h[:n]) in (None, "www.example.com") for n in range(len(h)))


def test_hello_split_over_packets_and_junk():
    names = NameMap()
    r = SniReader(names, ME)
    h = hello("www.python.org")
    cut = h.index(b"www.python.org") + 4  # in the middle of the name
    r.feed(packet(h[:cut], 5000))
    r.feed(packet(b"", 5000))  # a bare ACK in between
    assert names.get(CDN) is None
    r.feed(packet(h[cut:], 5000))
    assert names.get(f"5000>{CDN}") == names.get(CDN) == "www.python.org"
    assert not r._partial

    names = NameMap()
    r = SniReader(names, ME)
    r.feed(packet(h, 5000, src=CDN, dst=ME))  # someone else's connection to us
    for junk in (b"", b"\x45", packet(b"\x16\x03", 1), packet(b"GET / HTTP/1.1", 1), bytes(60)):
        r.feed(junk)
    assert not names._d
    for port in range(1, 600):  # hellos that never finish stay bounded
        r.feed(packet(h[:60], port))
    assert len(r._partial) == 256


def test_each_connection_keeps_its_own_name_on_a_shared_address(monkeypatch):
    names = NameMap()
    r = SniReader(names, ME)
    r.feed(packet(hello("www.python.org"), 5000))
    r.feed(packet(hello("pypi.org"), 5001))
    cache = json.dumps({"Entry": "other.fastly.net", "Type": 1, "Data": CDN})
    monkeypatch.setattr(dnsnames.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=cache))
    dnsnames.DnsCachePoller(names).poll()  # the DNS cache never replaces a name seen on the wire

    rows = [(6, ME, p, CDN, 443, "ESTABLISHED", None) for p in (5000, 5001, 5002)]
    snaps = iter([(rows, set()), ([], set())])
    gen = conntable_flows(snap=lambda: next(snaps), stats=False, sleep=lambda s: None, names=names)
    got = {f["src_port"]: f["requested_server_name"] for f in (next(gen), next(gen), next(gen))}
    assert got == {5000: "www.python.org", 5001: "pypi.org", 5002: "pypi.org"}
