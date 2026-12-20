import json
import struct
from types import SimpleNamespace

from cybertron_agent import dnsnames
from cybertron_agent.connflows import conntable_flows
from cybertron_agent.dnsnames import (
    NameMap,
    fill_name,
    names_from_ip_packet,
    parse_dns_cache_json,
    parse_response,
)
from cybertron_agent.schema import flow_to_record


def _label(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def _rr(owner: bytes, rtype: int, rdata: bytes) -> bytes:
    return owner + struct.pack(">HHIH", rtype, 1, 60, len(rdata)) + rdata


def dns_response() -> bytes:
    """www.example.com CNAME edge.cdn.net (via compression pointers), edge.cdn.net A + AAAA."""
    head = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0)
    q = _label("www.example.com") + struct.pack(">HH", 1, 1)
    ptr_q = b"\xc0\x0c"  # -> offset 12, the question name
    cname = _rr(ptr_q, 5, _label("edge.cdn.net"))
    edge_at = 12 + len(q) + len(ptr_q) + 10  # where the CNAME target name starts
    ptr_edge = struct.pack(">H", 0xC000 | edge_at)
    a = _rr(ptr_edge, 1, bytes([93, 184, 216, 34]))
    aaaa = _rr(ptr_edge, 28, bytes.fromhex("26062800022000010248189325c81946"))
    return head + q + cname + a + aaaa


def test_parse_follows_cname_chain_and_pointers():
    assert parse_response(dns_response()) == [
        ("93.184.216.34", "www.example.com"),
        ("2606:2800:220:1:248:1893:25c8:1946", "www.example.com"),
    ]


def test_parse_ignores_queries_and_garbage():
    msg = dns_response()
    query = msg[:2] + b"\x01\x00" + msg[4:]
    assert parse_response(query) == []
    for cut in range(len(msg)):
        parse_response(msg[:cut])  # never raises
    assert parse_response(msg[:40]) == []
    assert parse_response(b"") == []
    loop = struct.pack(">HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c"  # pointer to itself
    assert parse_response(loop) == []
    assert parse_response(bytes(range(256)) * 3) == []


def test_names_from_ipv4_udp_packet():
    dns = dns_response()
    udp = struct.pack(">HHHH", 53, 50000, 8 + len(dns), 0) + dns
    ip = bytes([0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 8, 8, 8, 8, 10, 0, 0, 2]) + udp
    assert names_from_ip_packet(ip)[0] == ("93.184.216.34", "www.example.com")
    tcp = ip[:9] + b"\x06" + ip[10:]
    assert names_from_ip_packet(tcp) == []
    other_port = ip[:20] + struct.pack(">H", 5353) + ip[22:]
    assert names_from_ip_packet(other_port) == []
    assert names_from_ip_packet(b"") == []


def test_name_map_bound_and_ttl():
    now = [0.0]
    m = NameMap(size=2, ttl=10, clock=lambda: now[0])
    m.put("1.1.1.1", "a")
    m.put("2.2.2.2", "b")
    m.put("3.3.3.3", "c")
    assert m.get("1.1.1.1") is None and m.get("3.3.3.3") == "c"
    now[0] = 11
    assert m.get("2.2.2.2") is None
    assert m.get(None) is None


def test_windows_cache_json():
    one = json.dumps({"Entry": "Example.COM", "Type": 1, "Data": "93.184.216.34"})
    assert parse_dns_cache_json(one) == [("93.184.216.34", "example.com")]
    many = json.dumps(
        [
            {"Entry": "a.com", "Type": 28, "Data": "2001:db8::1"},
            {"Entry": "b.com", "Type": 5, "Data": "c.com"},
            {"Entry": "d.com", "Type": 1, "Data": "not-an-ip"},
            "junk",
        ]
    )
    assert parse_dns_cache_json(many) == [("2001:db8::1", "a.com")]
    assert parse_dns_cache_json("") == [] and parse_dns_cache_json("{oops") == []


def test_poller_never_raises(monkeypatch):
    def boom(*a, **k):
        raise OSError("no powershell")

    monkeypatch.setattr(dnsnames.subprocess, "run", boom)
    dnsnames.DnsCachePoller(NameMap()).poll()


def test_sni_is_never_overwritten():
    assert fill_name({"requested_server_name": "sni.com"}, "dns.com") == {
        "requested_server_name": "sni.com"
    }
    assert fill_name({}, "dns.com") == {"requested_server_name": "dns.com"}
    assert fill_name({}, None) == {}

    base = dict(
        bidirectional_first_seen_ms=1, bidirectional_last_seen_ms=2, src_ip="10.0.0.2",
        src_port=5000, dst_ip="93.184.216.34", dst_port=443, protocol=6,
        bidirectional_packets=3, bidirectional_bytes=300,
        udps=SimpleNamespace(dns_name="www.example.com"),
    )  # fmt: skip
    assert flow_to_record(SimpleNamespace(**base))["requested_server_name"] == "www.example.com"
    sni = SimpleNamespace(**base, requested_server_name="real.example.com")
    assert flow_to_record(sni)["requested_server_name"] == "real.example.com"


def test_conntable_flows_named():
    names = NameMap()
    names.put("93.184.216.34", "www.example.com")
    snaps = iter(
        [([(6, "10.0.0.2", 5000, "93.184.216.34", 443, "ESTABLISHED", None)], set()), ([], set())]
    )

    gen = conntable_flows(snap=lambda: next(snaps), stats=False, sleep=lambda s: None, names=names)
    assert next(gen)["requested_server_name"] == "www.example.com"
