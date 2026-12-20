"""Windows: Windows Firewall rules for blocks, PowerShell for DNS/gateways, a SYSTEM
scheduled task as the service, TCP extended statistics for flow byte/packet counts."""

from __future__ import annotations

import ntpath
import os
import re
import socket
import struct
import time

from cybertron_agent.platforms.common import BlockLedger, run

PROGRAMDATA = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
PROGRAMFILES = os.environ.get("PROGRAMFILES", r"C:\Program Files")
SYSTEMROOT = os.environ.get("SYSTEMROOT", r"C:\Windows")
SYSTEMDRIVE = os.environ.get("SYSTEMDRIVE", "C:")
INSTALL_DIR = ntpath.join(PROGRAMFILES, "CyberTron")
STATE_DIR = ntpath.join(PROGRAMDATA, "CyberTron")
CONFIG_PATH = ntpath.join(STATE_DIR, "agent.json")
# Where malware lands (user folders, temp, ProgramData, task files). Never Program Files or the
# rest of %SystemRoot%: moving installed software or OS files away could break Windows.
# Same list as the console's check_path (console/app/analyst/actions.py).
ALLOWED_ROOTS = (
    ntpath.join(SYSTEMDRIVE + "\\", "Users"),
    PROGRAMDATA,
    ntpath.join(SYSTEMROOT, "Temp"),
    ntpath.join(SYSTEMROOT, "System32", "Tasks"),
)
ALLOWED_PREFIXES: tuple[str, ...] = ()
DENIED_ROOTS = (INSTALL_DIR, STATE_DIR)
CASE_INSENSITIVE = True
EXEC_MAGIC = (b"MZ",)
# Killing these crashes or logs off Windows.
PROTECTED_NAMES = frozenset(
    {
        "system",
        "registry",
        "secure system",
        "memory compression",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "svchost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
    }
)

_USERS = ntpath.join(SYSTEMDRIVE + "\\", "Users")
_STARTUP = r"Microsoft\Windows\Start Menu\Programs\Startup"
FILE_WATCH = {
    "persistence": (
        ntpath.join(PROGRAMDATA, _STARTUP),
        ntpath.join(_USERS, "*", "AppData", "Roaming", _STARTUP),
        ntpath.join(SYSTEMROOT, "System32", "Tasks"),
        ntpath.join(SYSTEMROOT, "System32", "GroupPolicy", "Machine", "Scripts"),
        ntpath.join(SYSTEMROOT, "System32", "WindowsPowerShell", "v1.0", "profile.ps1"),
        ntpath.join(_USERS, "*", "Documents", "WindowsPowerShell", "*profile.ps1"),
    ),
    "credentials": (
        ntpath.join(SYSTEMROOT, "System32", "drivers", "etc", "hosts"),
        ntpath.join(PROGRAMDATA, "ssh", "administrators_authorized_keys"),
        ntpath.join(PROGRAMDATA, "ssh", "sshd_config"),
        ntpath.join(_USERS, "*", ".ssh", "authorized_keys"),
    ),
    "tmp_exec": (
        ntpath.join(SYSTEMROOT, "Temp"),
        ntpath.join(_USERS, "*", "AppData", "Local", "Temp"),
        ntpath.join(_USERS, "Public"),
    ),
    "system_bin": (ntpath.join(SYSTEMROOT, "System32", "*.exe"),),
}

# Drive-absolute only: no UNC/device paths (\\server, \\?\), no alternate data streams (":"),
# no components ending in "." or " " (Windows strips them, which could dodge a root check).
_SEG = r'[^\\/:*?"<>|\0]*[^\\/:*?"<>|\0. ]'
_PATH = re.compile(rf"[A-Za-z]:\\(?:{_SEG}(?:\\{_SEG})*)?")
RULE_PREFIX = "CyberTron-block-"
LEDGER = BlockLedger(ntpath.join(STATE_DIR, "blocks.json"))
_PS = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]


def valid_path(path: str) -> bool:
    return bool(_PATH.fullmatch(path))


def protected_process(proc) -> str | None:
    if proc.pid == 4 or proc.name().lower() in PROTECTED_NAMES:
        return "critical Windows process"
    return None


_net_cache: tuple[float, set[str]] = (float("-inf"), set())  # (fetched at, addrs)


def _netcfg() -> set[str]:
    """Default-route next hops and DNS servers of every adapter (cached 60 s)."""
    global _net_cache
    if time.monotonic() - _net_cache[0] < 60:
        return _net_cache[1]
    r = run(
        [
            *_PS,
            "(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -EA SilentlyContinue).NextHop;"
            "(Get-DnsClientServerAddress -EA SilentlyContinue).ServerAddresses",
        ],
        timeout=30,
    )
    if r.returncode:
        raise RuntimeError(f"cannot read gateways/DNS: {r.stderr.strip()[:200]}")
    found = {ln.strip().split("%")[0] for ln in r.stdout.splitlines() if ln.strip()}
    _net_cache = (time.monotonic(), found)
    return found


def gateways() -> set[str]:
    return _netcfg()


def nameservers() -> set[str]:
    return _netcfg()


def _netsh(*args: str):
    return run(["netsh", "advfirewall", "firewall", *args])


def block(ip: str, ttl_s: int) -> None:
    name = RULE_PREFIX + ip
    _netsh("delete", "rule", f"name={name}")  # re-block refreshes, never duplicates
    for direction in ("out", "in"):
        r = _netsh(
            "add", "rule", f"name={name}", f"dir={direction}", "action=block",
            f"remoteip={ip}", "enable=yes", "profile=any",
        )  # fmt: skip
        if r.returncode:
            raise RuntimeError(f"netsh failed: {(r.stdout + r.stderr).strip()[:200]}")
    LEDGER.add(ip, ttl_s)


def unblock(ip: str) -> None:
    name = RULE_PREFIX + ip
    if is_blocked(ip):
        r = _netsh("delete", "rule", f"name={name}")
        if r.returncode:
            raise RuntimeError(f"netsh failed: {(r.stdout + r.stderr).strip()[:200]}")
    LEDGER.remove(ip)


def is_blocked(ip: str) -> bool:
    return _netsh("show", "rule", f"name={RULE_PREFIX}{ip}").returncode == 0


def expire_blocks() -> None:
    for ip in LEDGER.expired():
        unblock(ip)


def default_interface() -> str | None:
    """Npcap device of the default route, for nfstream; None without Npcap (-> fallback)."""
    if not os.path.isdir(ntpath.join(SYSTEMROOT, "System32", "Npcap")):
        return None
    r = run(
        [
            *_PS,
            "(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | "
            "Select-Object -First 1 | Get-NetAdapter).InterfaceGuid",
        ],
        timeout=30,
    )
    guid = r.stdout.strip()
    return rf"\Device\NPF_{guid}" if re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", guid) else None


# ---------------------------------------------------------------- TCP extended statistics
class TcpEStats:
    """Per-connection packet/byte counters (GetPerTcp[6]ConnectionEStats, needs admin).

    Collection starts when the agent first sees a connection, so bytes sent before that
    (about one sampling interval) are not counted. Returns None where unavailable.
    """

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes as w

        class Row4(ctypes.Structure):
            _fields_ = [("state", w.DWORD), ("laddr", w.DWORD), ("lport", w.DWORD),
                        ("raddr", w.DWORD), ("rport", w.DWORD)]  # fmt: skip

        class Row6(ctypes.Structure):
            _fields_ = [("state", w.DWORD), ("laddr", ctypes.c_ubyte * 16), ("lscope", w.DWORD),
                        ("lport", w.DWORD), ("raddr", ctypes.c_ubyte * 16),
                        ("rscope", w.DWORD), ("rport", w.DWORD)]  # fmt: skip

        class Rw(ctypes.Structure):
            _fields_ = [("enable", ctypes.c_ubyte)]

        u64, ul = ctypes.c_uint64, w.ULONG

        class Rod(ctypes.Structure):  # TCP_ESTATS_DATA_ROD_v0
            _fields_ = [("bytes_out", u64), ("dsegs_out", u64), ("bytes_in", u64),
                        ("dsegs_in", u64), ("segs_out", u64), ("segs_in", u64),
                        ("soft_err", ul), ("soft_reason", ul), ("snd_una", ul), ("snd_nxt", ul),
                        ("snd_max", ul), ("thru_acked", u64), ("rcv_nxt", ul),
                        ("thru_recv", u64)]  # fmt: skip

        self._c, self._Row4, self._Row6, self._Rw, self._Rod = ctypes, Row4, Row6, Rw, Rod
        self._api = ctypes.WinDLL("iphlpapi")
        self._enabled: set[tuple] = set()

    def _row(self, laddr: str, lport: int, raddr: str, rport: int):
        if ":" in laddr:
            r = self._Row6()
            r.laddr[:] = socket.inet_pton(socket.AF_INET6, laddr.split("%")[0])
            r.raddr[:] = socket.inet_pton(socket.AF_INET6, raddr.split("%")[0])
            fn = "Tcp6"
        else:
            r = self._Row4()
            r.laddr = struct.unpack("<I", socket.inet_aton(laddr))[0]
            r.raddr = struct.unpack("<I", socket.inet_aton(raddr))[0]
            fn = "Tcp"
        r.state = 5  # MIB_TCP_STATE_ESTAB
        r.lport, r.rport = socket.htons(lport), socket.htons(rport)
        return r, fn

    def read(self, laddr: str, lport: int, raddr: str, rport: int) -> dict | None:
        """{packets_out, bytes_out, packets_in, bytes_in} or None."""
        c = self._c
        try:
            row, fn = self._row(laddr, lport, raddr, rport)
        except (OSError, ValueError):
            return None
        key = (laddr, lport, raddr, rport)
        if key not in self._enabled:
            rw = self._Rw(1)
            set_fn = getattr(self._api, f"SetPer{fn}ConnectionEStats")
            if set_fn(c.byref(row), 1, c.byref(rw), 0, c.sizeof(rw), 0) != 0:
                return None
            self._enabled.add(key)
            if len(self._enabled) > 20000:
                self._enabled.clear()
        rod = self._Rod()
        get_fn = getattr(self._api, f"GetPer{fn}ConnectionEStats")
        if get_fn(c.byref(row), 1, None, 0, 0, None, 0, 0, c.byref(rod), 0, c.sizeof(rod)):
            return None
        return {
            "packets_out": rod.segs_out,
            "bytes_out": rod.bytes_out,
            "packets_in": rod.segs_in,
            "bytes_in": rod.bytes_in,
        }

    def forget(self, key: tuple) -> None:
        self._enabled.discard(key)
