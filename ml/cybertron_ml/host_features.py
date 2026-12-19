"""Host (process) feature space shared by training (BETH + lab) and the console.

Single source of truth for ``kind="process"`` HostEvents (docs/CONTRACT.md, Phase 3). Only the
stdlib is needed. Missing or malformed fields fall back to neutral defaults; never raises.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

HOST_FEATURE_VERSION = "1"

HOST_FEATURES: list[str] = [
    "uid_root",
    "uid_system",
    "pid_low",
    "ppid_init",
    "mnt_ns_host",
    "argc",
    "n_open_files",
    "n_connections",
    "n_outbound_uncommon_port",
    "children",
    "threads",
    "name_is_shell",
    "parent_is_shell",
    "parent_is_net_service",
    "exe_in_tmp",
    "exe_deleted",
    "name_is_known_tool",
    "cmdline_has_devtcp",
    "cmdline_has_download_exec",
    "name_len",
    "name_entropy",
]

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash"}
NET_SERVICES = {
    "sshd", "nginx", "apache2", "httpd", "php-fpm", "php-fpm7", "php-fpm8", "node", "java",
    "python", "python3", "gunicorn", "uwsgi", "mysqld", "mariadbd", "postgres", "tomcat",
}  # fmt: skip
KNOWN_TOOLS = {
    "nmap", "masscan", "hydra", "hping3", "nc", "ncat", "netcat", "socat", "xmrig", "minerd",
}  # fmt: skip
TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")  # noqa: S108
COMMON_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 3306, 5432, 8080}
_DL_EXEC = re.compile(r"(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b")


def _num(v: Any, default: float = 0.0) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return default
    return f if math.isfinite(f) else default


def _lst(v: Any) -> list:
    return v if isinstance(v, list) else []


def _str(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _base(name: str) -> str:
    return name.rsplit("/", 1)[-1].lower()


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def host_vector(event: dict) -> list[float]:
    """Feature vector (order = HOST_FEATURES) for one process HostEvent."""
    e = event if isinstance(event, dict) else {}
    uid = _num(e.get("uid"), -1.0)
    pid = _num(e.get("pid"), -1.0)
    ppid = _num(e.get("ppid"), -1.0)
    name = _str(e.get("name"))
    nb = _base(name)
    pb = _base(_str(e.get("parent_name")))
    exe = _str(e.get("exe"))
    cmd = _str(e.get("cmdline")).lower()
    conns = [c for c in _lst(e.get("connections")) if isinstance(c, dict)]
    uncommon = sum(
        1
        for c in conns
        if c.get("raddr")
        and _num(c.get("rport"), 0) not in COMMON_PORTS
        and _num(c.get("rport")) > 0
    )
    argc = e.get("argc")
    if argc is None:
        argc = len(cmd.split())
    f = [
        uid == 0,
        0 <= uid < 1000,
        0 <= pid < 3,
        0 <= ppid <= 2,
        e.get("mnt_ns_host") is True,
        _num(argc),
        _num(e.get("n_open_files"), len(_lst(e.get("open_files")))),
        len(conns),
        uncommon,
        _num(e.get("children")),
        _num(e.get("threads")),
        nb in SHELLS,
        pb in SHELLS,
        pb in NET_SERVICES,
        exe.startswith(TMP_PREFIXES),
        e.get("exe_deleted") is True,
        nb in KNOWN_TOOLS,
        "/dev/tcp/" in cmd or "/dev/udp/" in cmd,
        bool(_DL_EXEC.search(cmd)),
        len(name),
        _entropy(name),
    ]
    return [float(x) for x in f]
