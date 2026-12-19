"""Discover the host's own IP addresses (reported to the console in heartbeats)."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import shutil
import socket
import subprocess
from collections.abc import Callable, Iterable

log = logging.getLogger(__name__)

MAX_IPS = 32
_CMD_TIMEOUT_S = 5
_IFCONFIG_RE = re.compile(r"^\s*inet6?\s+(?:addr:\s*)?(\S+)", re.MULTILINE)


def _usable(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(raw.split("%", 1)[0].split("/", 1)[0].strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return None
    return ip


def filter_ips(candidates: Iterable[str]) -> list[str]:
    """Drop loopback/link-local/multicast/unspecified, dedupe, IPv4 first, cap at MAX_IPS."""
    seen: dict[str, ipaddress.IPv4Address | ipaddress.IPv6Address] = {}
    for raw in candidates:
        if not isinstance(raw, str):
            continue
        ip = _usable(raw)
        if ip is not None:
            seen.setdefault(str(ip), ip)
    ordered = sorted(seen.values(), key=lambda ip: ip.version)  # stable: keeps discovery order
    return [str(ip) for ip in ordered][:MAX_IPS]


def parse_ip_json(text: str) -> list[str]:
    """Addresses from `ip -j addr show` output."""
    out: list[str] = []
    for iface in json.loads(text) or []:
        for addr in iface.get("addr_info") or []:
            local = addr.get("local")
            if local and addr.get("family") in ("inet", "inet6"):
                out.append(local)
    return out


def parse_ifconfig(text: str) -> list[str]:
    """Addresses from BSD/macOS (or net-tools) `ifconfig` output."""
    return _IFCONFIG_RE.findall(text)


def _run(cmd: list[str]) -> str | None:
    if shutil.which(cmd[0]) is None:
        return None
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=_CMD_TIMEOUT_S, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout if res.returncode == 0 else None


def _from_ip_cmd() -> list[str]:
    text = _run(["ip", "-j", "addr", "show"])
    return parse_ip_json(text) if text else []


def _from_ifconfig() -> list[str]:
    text = _run(["ifconfig"])
    return parse_ifconfig(text) if text else []


def _from_psutil() -> list[str]:
    """Windows has neither `ip` nor `ifconfig`; psutil reads the adapters directly."""
    import psutil

    return [a.address for addrs in psutil.net_if_addrs().values() for a in addrs if a.family in
            (socket.AF_INET, socket.AF_INET6)]  # fmt: skip


def _from_sockets() -> list[str]:
    out: list[str] = []
    try:  # UDP "connect" only selects a route; no packet is sent.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            out.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            out.append(str(info[4][0]))
    except OSError:
        pass
    return out


_SOURCES: tuple[Callable[[], list[str]], ...] = (
    _from_ip_cmd,
    _from_ifconfig,
    _from_psutil,
    _from_sockets,
)


def local_ips() -> list[str]:
    """All non-loopback, non-link-local, non-multicast IPv4/IPv6 addresses. Never raises."""
    for source in _SOURCES:
        try:
            ips = filter_ips(source())
        except Exception as exc:  # malformed output etc.
            log.debug("netinfo source %s failed: %s", source.__name__, exc)
            continue
        if ips:
            return ips
    return []
