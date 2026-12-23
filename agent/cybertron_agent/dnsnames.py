"""Which domain did the device resolve for an IP? Used to name flows that carry no TLS SNI.

Two feeds fill one bounded ip -> name map:
* packet capture: DNS responses seen by nfstream (``DnsNamePlugin``);
* Windows connection-table mode: the OS resolver cache (``DnsCachePoller``). Browsers bypass it;
  winsni reads their site names from the connections themselves.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
import threading
import time
from collections import OrderedDict

log = logging.getLogger(__name__)

A, CNAME, AAAA = 1, 5, 28


class NameMap:
    """Thread-safe ip -> name, newest wins, at most ``size`` entries, each kept ``ttl`` seconds."""

    def __init__(self, size: int = 4096, ttl: float = 3600, clock=time.monotonic) -> None:
        self.size, self.ttl, self.clock = size, ttl, clock
        self._d: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._lock = threading.Lock()

    def put(self, ip: str, name: str) -> None:
        with self._lock:
            self._d[ip] = (name, self.clock())
            self._d.move_to_end(ip)
            while len(self._d) > self.size:
                self._d.popitem(last=False)

    def get(self, ip: str | None) -> str | None:
        if not ip:
            return None
        with self._lock:
            hit = self._d.get(ip)
            if hit is None:
                return None
            if self.clock() - hit[1] > self.ttl:
                del self._d[ip]
                return None
            return hit[0]


def _name(msg: bytes, off: int) -> tuple[str, int]:
    """Decode a (possibly compressed) name at ``off``; returns (name, offset after it)."""
    labels: list[str] = []
    end = None
    for _ in range(128):  # bounds both labels and pointer jumps (no loops)
        n = msg[off]
        if n == 0:
            return ".".join(labels).lower(), end if end is not None else off + 1
        if n & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            continue
        if n > 63 or off + 1 + n > len(msg):
            raise ValueError("bad label")
        labels.append(msg[off + 1 : off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    raise ValueError("name too long")


def parse_response(msg: bytes) -> list[tuple[str, str]]:
    """[(ip, queried name)] from a DNS response message. Never raises."""
    try:
        if len(msg) < 12 or not msg[2] & 0x80:  # QR bit: responses only
            return []
        qd = int.from_bytes(msg[4:6], "big")
        an = int.from_bytes(msg[6:8], "big")
        off = 12
        for _ in range(min(qd, 4)):
            _, off = _name(msg, off)
            off += 4
        parent: dict[str, str] = {}  # cname target -> alias that pointed at it
        addrs: list[tuple[str, str]] = []
        for _ in range(min(an, 64)):
            owner, off = _name(msg, off)
            if off + 10 > len(msg):
                break
            rtype = int.from_bytes(msg[off : off + 2], "big")
            rdlen = int.from_bytes(msg[off + 8 : off + 10], "big")
            rdata = off + 10
            off = rdata + rdlen
            if off > len(msg):
                break
            if rtype == CNAME:
                parent[_name(msg, rdata)[0]] = owner
            elif (rtype, rdlen) in ((A, 4), (AAAA, 16)):
                addrs.append((str(ipaddress.ip_address(msg[rdata:off])), owner))
        out = []
        for ip, name in addrs:
            for _ in range(16):  # walk the CNAME chain back to the name the device asked for
                if name not in parent:
                    break
                name = parent[name]
            if name:
                out.append((ip, name))
        return out
    except (IndexError, ValueError):
        return []


def names_from_ip_packet(pkt: bytes) -> list[tuple[str, str]]:
    """parse_response on a raw IPv4/IPv6 packet if it is a UDP datagram from port 53."""
    try:
        if pkt[0] >> 4 == 4:
            if pkt[9] != 17:
                return []
            udp = (pkt[0] & 0x0F) * 4
        elif pkt[0] >> 4 == 6:
            if pkt[6] != 17:  # shortcut: no IPv6 extension headers (DNS replies carry none)
                return []
            udp = 40
        else:
            return []
        if int.from_bytes(pkt[udp : udp + 2], "big") != 53:
            return []
        return parse_response(pkt[udp + 8 :])
    except IndexError:
        return []


def fill_name(rec: dict, name: str | None) -> dict:
    """Set requested_server_name from a resolved name, never over a real SNI."""
    if name and not rec.get("requested_server_name"):
        rec["requested_server_name"] = name
    return rec


def make_plugin(names: NameMap):
    """nfstream plugin: learn names from DNS replies, tag each new flow with flow.udps.dns_name."""
    from nfstream import NFPlugin  # type: ignore[import-not-found]

    class DnsNamePlugin(NFPlugin):
        def _learn(self, packet) -> None:
            if packet.protocol == 17 and packet.src_port == 53:
                for ip, name in names_from_ip_packet(packet.ip_packet):
                    names.put(ip, name)

        def on_init(self, packet, flow):
            self._learn(packet)
            flow.udps.dns_name = names.get(flow.dst_ip)

        def on_update(self, packet, flow):
            self._learn(packet)

    return DnsNamePlugin()


def parse_dns_cache_json(text: str) -> list[tuple[str, str]]:
    """[(ip, name)] from ``Get-DnsClientCache | Select Entry,Type,Data | ConvertTo-Json``
    (one object or a list). Never raises."""
    try:
        data = json.loads(text) if text.strip() else []
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict) or row.get("Type") not in (A, AAAA):
            continue
        ip, name = row.get("Data"), row.get("Entry")
        if isinstance(ip, str) and isinstance(name, str) and name:
            try:
                out.append((str(ipaddress.ip_address(ip)), name.lower().rstrip(".")))
            except ValueError:
                continue
    return out


_CACHE_CMD = [
    "powershell", "-NoProfile", "-NonInteractive", "-Command",
    "Get-DnsClientCache | Select-Object Entry,Type,Data | ConvertTo-Json -Compress",
]  # fmt: skip


class DnsCachePoller:
    """Windows: copy the resolver cache into ``names`` every ``every`` seconds."""

    def __init__(self, names: NameMap, every: float = 30) -> None:
        self.names, self.every = names, every

    def poll(self) -> None:
        try:
            r = subprocess.run(
                _CACHE_CMD, capture_output=True, text=True, timeout=20, check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )  # fmt: skip
            for ip, name in parse_dns_cache_json(r.stdout):
                if self.names.get(ip) is None:  # never over a name seen on the wire
                    self.names.put(ip, name)
        except Exception as exc:  # never take the collector down
            log.debug("DNS cache read failed: %s", exc)

    def _run(self) -> None:
        while True:
            self.poll()
            time.sleep(self.every)

    def start(self) -> None:
        threading.Thread(target=self._run, name="cybertron-dnscache", daemon=True).start()
