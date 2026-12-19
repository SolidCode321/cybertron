"""One-click response, console side: safety checks before an action is queued."""

from __future__ import annotations

import contextlib
import ipaddress
import posixpath
import re
import socket
from urllib.parse import urlparse

from app.core.config import get_settings

EXECUTABLE = ("kill_process", "quarantine_file", "block_ip", "restore_file", "unblock_ip")
UNDO = {"quarantine_file": "restore_file", "block_ip": "unblock_ip"}
MAX_TTL_S = 7 * 86400
ROOTS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/opt/", "/usr/local/")  # noqa: S108
# /etc/crontab itself is read-only for the agent, so only the directories qualify.
ETC_ROOTS = ("/etc/cron.", "/etc/systemd/system/")
AGENT_ROOT = "/opt/cybertron/"  # CT4-03: never offer to quarantine the agent itself
# macOS (same agent-side lists: agent/cybertron_agent/platforms/darwin.py). /etc and /var are
# symlinks into /private there; the agent resolves them before its own check.
MAC_ROOTS = ("/Users/", "/private/tmp/", "/private/var/folders/", "/var/folders/",
             "/private/var/tmp/", "/Library/LaunchAgents/", "/Library/LaunchDaemons/")  # fmt: skip
MAC_DENY = ("/Library/LaunchDaemons/com.cybertron.agent.plist",)
# Windows (agent/cybertron_agent/platforms/windows.py): user folders, temp, ProgramData and task
# files; never Program Files or the rest of the Windows folder. Compared case-insensitively.
WIN_ROOTS = ("users\\", "programdata\\", "windows\\temp\\", "windows\\system32\\tasks\\")
WIN_DENY = ("programdata\\cybertron\\", "program files\\cybertron\\")
# Drive-absolute only: no UNC/device paths (\\server, \\?\), no alternate data streams (a ':'
# after the drive), no component ending in '.' or ' ' (Windows strips those).
_WSEG = r'[^\\/:*?"<>|\x00]*[^\\/:*?"<>|\x00. ]'
WIN_PATH = re.compile(rf"[A-Za-z]:\\{_WSEG}(?:\\{_WSEG})*")
RESOLVERS = {  # well-known public DNS servers: blocking one would break the internet
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "2606:4700:4700::1111", "2001:4860:4860::8888",
}  # fmt: skip
SHA = re.compile(r"^[0-9a-f]{64}$")
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class Unsafe(ValueError):
    """The action was refused by a console safety check (message is user-readable)."""


def console_ips() -> set[str]:
    host = urlparse(get_settings().public_url).hostname or ""
    out = {host}
    with contextlib.suppress(OSError):
        out |= {i[4][0] for i in socket.getaddrinfo(host, None)}
    return out


def check_ip(ip: object) -> str:
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError as exc:
        raise Unsafe("That is not a valid internet address.") from exc
    # CT4-02: IPv6 forms that embed an IPv4 address (NAT64, mapped, 6to4, Teredo) are refused
    # outright, so 64:ff9b::a00:1 (= 10.0.0.1) or 64:ff9b::808:808 (= 8.8.8.8) cannot slip past.
    embeds_v4 = addr.version == 6 and (
        addr.ipv4_mapped or addr.sixtofour or addr.teredo or addr in NAT64
    )
    if not addr.is_global or addr.is_multicast or addr.is_reserved or embeds_v4:
        raise Unsafe("Addresses inside your own network are never blocked.")
    if str(addr) in RESOLVERS or str(addr) in console_ips():
        raise Unsafe("That address is needed for your internet or for CyberTron itself.")
    return str(addr)


def check_path(path: object) -> str:
    """Linux/macOS absolute paths or Windows drive paths under the quarantine roots. The OS is
    told apart by the path's form (a drive letter vs a leading '/'), which is unambiguous; the
    agent re-checks against its own OS's list before touching anything."""
    p = str(path or "")
    if len(p) > 512 or "\x00" in p:
        raise Unsafe("That file location is not allowed.")
    if re.match(r"[A-Za-z]:", p):
        parts = p[3:].split("\\")
        if not WIN_PATH.fullmatch(p) or ".." in parts or "." in parts:
            raise Unsafe("That file location is not allowed.")
        rest = p[3:].lower()
        if not rest.startswith(WIN_ROOTS) or rest.startswith(WIN_DENY):
            raise Unsafe("Files in that location are never moved automatically.")
        return p
    if not p.startswith("/") or ".." in p.split("/"):
        raise Unsafe("That file location is not allowed.")
    p = posixpath.normpath(p)
    mac = p.startswith(MAC_ROOTS) and p.lower() not in (x.lower() for x in MAC_DENY)
    if not (p.startswith(ROOTS + ETC_ROOTS) or mac) or (p + "/").lower().startswith(AGENT_ROOT):
        raise Unsafe("Files in that location are never moved automatically.")
    return p


def _int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate(kind: str, params: dict) -> dict:
    """Return clean params or raise Unsafe. Private/loopback/console/resolvers never blocked."""
    if kind == "kill_process":
        pid, start = params.get("pid"), params.get("start_ms")
        if not _int(pid) or pid <= 1:
            raise Unsafe("That program cannot be stopped.")
        if not _int(start) or start <= 0:
            raise Unsafe("Cannot tell which program this is any more.")
        return {"pid": pid, "start_ms": start}
    if kind == "quarantine_file":
        return {"path": check_path(params.get("path"))}
    if kind == "restore_file":
        sha = str(params.get("sha256") or "")
        if not SHA.match(sha):
            raise Unsafe("Missing file fingerprint.")
        return {"sha256": sha}
    if kind == "block_ip":
        ttl = params.get("ttl_s", MAX_TTL_S)
        if not _int(ttl):
            raise Unsafe("Invalid block length.")
        return {"ip": check_ip(params.get("ip")), "ttl_s": max(1, min(ttl, MAX_TTL_S))}
    if kind == "unblock_ip":
        try:
            return {"ip": str(ipaddress.ip_address(str(params.get("ip"))))}
        except ValueError as exc:
            raise Unsafe("That is not a valid internet address.") from exc
    raise Unsafe("Unknown action.")


def wording(kind: str, params: dict) -> tuple[str, str, str]:
    """(button label, what it does, is it safe) for a non-technical reader."""
    if kind == "kill_process":
        return (
            "Stop this program",
            "Closes the suspicious program that is running right now.",
            "Safe. If it was something you use, just open it again.",
        )
    if kind == "quarantine_file":
        return (
            "Move this file to quarantine (you can restore it)",
            "Moves the file somewhere safe so it can no longer run.",
            "Safe. Nothing is deleted and you can undo it.",
        )
    if kind == "block_ip":
        days = max(1, round(params.get("ttl_s", MAX_TTL_S) / 86400))
        return (
            f"Block this internet address for {days} days",
            "Stops this device from talking to that outside computer.",
            "Safe. The block ends by itself and you can undo it.",
        )
    return ("Undo", "Puts things back the way they were.", "Safe.")
