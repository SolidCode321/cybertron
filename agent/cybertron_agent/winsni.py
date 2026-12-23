"""Windows without Npcap: the site name (TLS SNI) of each outgoing HTTPS connection.

Browsers resolve names themselves, so the Windows DNS cache never sees them. A raw socket with
SIO_RCVALL shows an administrator this device's own outgoing packets with no driver; only the
ClientHello's server name is kept. shortcut: IPv4 only and no QUIC (its hello is encrypted), such
connections fall back to the name last seen for their address; Npcap covers both.
"""

from __future__ import annotations

import logging
import re
import socket
import threading
import time
from collections import OrderedDict

from cybertron_agent.dnsnames import NameMap
from cybertron_agent.netinfo import local_ips

log = logging.getLogger(__name__)

RCVALL_IPLEVEL = 3  # this host's packets only; the network card is not made promiscuous
SESSION_S = 300  # reopen the socket this often: it can go deaf after sleep or a Wi-Fi change
_HOST = re.compile(r"[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9])?")


def conn_key(src_port: int, dst_ip: str) -> str:
    return f"{src_port}>{dst_ip}"


def parse_sni(rec: bytes) -> str | None:
    """Server name in a TLS ClientHello record; None if absent or not received yet."""
    try:
        i = 43  # record header 5, handshake header 4, version 2, random 32
        i += 1 + rec[i]  # session id
        i += 2 + int.from_bytes(rec[i : i + 2], "big")  # cipher suites
        i += 1 + rec[i]  # compression methods
        i += 2  # extensions length
        while i + 4 <= len(rec):
            kind, size = (
                int.from_bytes(rec[i : i + 2], "big"),
                int.from_bytes(rec[i + 2 : i + 4], "big"),
            )
            if kind == 0:
                if i + 4 + size > len(rec):
                    return None
                name = rec[i + 9 : i + 4 + size].decode("ascii").lower()
                return name if "." in name and _HOST.fullmatch(name) else None
            i += 4 + size
    except (IndexError, UnicodeDecodeError):
        pass
    return None


class SniReader:
    """Feeds the raw IPv4 packets of one local address into ``names``."""

    def __init__(self, names: NameMap, addr: str) -> None:
        self.names, self.addr = names, socket.inet_aton(addr)
        self._partial: OrderedDict[str, bytes] = OrderedDict()  # hellos split over packets

    def feed(self, pkt: bytes) -> None:
        if len(pkt) < 40 or pkt[0] >> 4 != 4 or pkt[9] != 6 or pkt[12:16] != self.addr:
            return
        tcp = (pkt[0] & 0x0F) * 4
        if len(pkt) < tcp + 20:
            return
        data = pkt[tcp + (pkt[tcp + 12] >> 4) * 4 :]
        if not data:
            return
        dst = socket.inet_ntoa(pkt[16:20])
        key = conn_key(int.from_bytes(pkt[tcp : tcp + 2], "big"), dst)
        head = self._partial.pop(key, b"")
        if not head and not (data[:2] == b"\x16\x03" and data[5:6] == b"\x01"):
            return
        rec = head + data
        name = parse_sni(rec)
        if name:
            self.names.put(key, name)
            self.names.put(dst, name)
        elif len(rec) < 5 + int.from_bytes(rec[3:5], "big"):
            self._partial[key] = rec
            if len(self._partial) > 256:
                self._partial.popitem(last=False)


class SniWatch:
    """One reader thread per local IPv4 address, following address changes."""

    def __init__(self, names: NameMap) -> None:
        self.names = names
        self.addrs: set[str] = set()
        self._running: set[str] = set()
        self._warned = False

    def _session(self, addr: str) -> None:
        reader = SniReader(self.names, addr)
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            s.bind((addr, 0))
            s.ioctl(socket.SIO_RCVALL, RCVALL_IPLEVEL)
            s.settimeout(1)
            end, n = time.monotonic() + SESSION_S, 0
            while addr in self.addrs and time.monotonic() < end:
                try:
                    reader.feed(s.recv(65535))
                except TimeoutError:
                    continue
                n += 1
                if n % 500 == 0:  # caps the CPU used on a busy link (about 10,000 packets/s)
                    time.sleep(0.05)

    def _read(self, addr: str) -> None:
        try:
            while addr in self.addrs:
                self._session(addr)
        except OSError as exc:  # not an administrator, or the address went away: retried
            if not self._warned:
                self._warned = True
                log.warning("site names of HTTPS connections unavailable (%s); retrying", exc)
        finally:
            self._running.discard(addr)

    def _run(self) -> None:
        while True:
            self.addrs = {ip for ip in local_ips() if ":" not in ip}
            for addr in self.addrs - self._running:
                self._running.add(addr)
                threading.Thread(target=self._read, args=(addr,), daemon=True).start()
            time.sleep(30)

    def start(self) -> None:
        threading.Thread(target=self._run, name="cybertron-sni", daemon=True).start()
