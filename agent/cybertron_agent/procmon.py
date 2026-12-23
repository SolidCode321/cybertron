"""Process telemetry: psutil poll -> kind="process" HostEvents (first sight + material change)."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import sys
import threading
import time
from collections import Counter

import psutil

log = logging.getLogger(__name__)

MAX_STATE = 20_000
MAX_SET = 256
HOT_CPU, HOT_S = 80.0, 30.0
_ERR = (psutil.Error, OSError)

_RULES = [
    (re.compile(r"(?i)(bearer\s+)\S+"), r"\1***"),
    (re.compile(r"(?i)(://[^/\s:@]+:)[^@\s/]+@"), r"\1***@"),
    (  # key=value / key: value
        re.compile(r"(?i)((?:password|passwd|pwd|token|secret|key|auth)[\w.-]*\s*[=:]\s*)\S+"),
        r"\1***",
    ),
    (  # --password value
        re.compile(
            r"(?i)(\s--?[\w-]*(?:password|passwd|pwd|token|secret|key|auth)[\w-]*\s+)(?!-)\S+"
        ),
        r"\1***",
    ),
]


def mask_cmdline(s: str) -> str:
    # Cut first: matching time grows with the square of the length, and one long encoded
    # command (30,000 characters) froze the whole agent for minutes.
    s = s[:4096]
    for rx, rep in _RULES:
        s = rx.sub(rep, s)
    return s[:1024]


def _g(fn, default=None):
    try:
        return fn()
    except _ERR:
        return default


def _exe_deleted(pid: int) -> bool:
    try:
        return os.readlink(f"/proc/{pid}/exe").endswith(" (deleted)")
    except OSError:
        return False


def _mnt_host(pid: int) -> bool | None:
    try:
        return os.stat(f"/proc/{pid}/ns/mnt").st_ino == os.stat("/proc/1/ns/mnt").st_ino
    except OSError:
        return None


def start_ms(proc: psutil.Process) -> int:
    return int(proc.create_time() * 1000)


class SockTable:
    """psutil.net_connections cached <= ttl seconds: per-pid sockets + local->pid for flows."""

    def __init__(self, ttl: float = 2.0) -> None:
        self.ttl = ttl
        self._t = 0.0
        self._lock = threading.Lock()
        self.by_pid: dict[int, list[dict]] = {}
        self.local: dict[tuple[str, int], int] = {}
        self._info: dict[int, dict | None] = {}

    def refresh(self) -> dict[int, list[dict]]:
        with self._lock:
            if time.monotonic() - self._t < self.ttl:
                return self.by_pid
            by_pid: dict[int, list[dict]] = {}
            local: dict[tuple[str, int], int] = {}
            for c in _g(lambda: psutil.net_connections("inet"), []):
                if c.pid is None or not c.laddr:
                    continue
                r = c.raddr or ()
                by_pid.setdefault(c.pid, []).append(
                    {
                        "proto": "tcp" if c.type == 1 else "udp",
                        "laddr": c.laddr.ip,
                        "lport": c.laddr.port,
                        "raddr": r[0] if r else "",
                        "rport": r[1] if r else 0,
                        "status": c.status if c.status != "NONE" else "",
                    }
                )
                local[(c.laddr.ip, c.laddr.port)] = c.pid
            self.by_pid, self.local, self._t = by_pid, local, time.monotonic()
            if len(self._info) > 2000:
                self._info.clear()
            return by_pid

    def annotate(self, rec: dict) -> None:
        """Add rec["process"] = {pid,name,exe} if the local socket's owner is known."""
        self.refresh()
        for ip, port in (
            (rec.get("src_ip"), rec.get("src_port")),
            (rec.get("dst_ip"), rec.get("dst_port")),
        ):
            pid = self.local.get((ip, port))
            if pid is None:
                continue
            if pid not in self._info:
                try:
                    p = psutil.Process(pid)
                    self._info[pid] = {
                        "pid": pid,
                        "name": p.name()[:64],
                        "exe": _g(p.exe, "")[:512],
                    }
                except _ERR:
                    self._info[pid] = None
            if self._info[pid]:
                rec["process"] = self._info[pid]
                return


_SHA_CACHE: dict[tuple, str] = {}
MAX_HASH_BYTES = 50 * 1024 * 1024


def exe_sha256(path: str) -> str | None:
    """sha256 of an executable <= 50 MB, cached by (path, mtime, size). Best effort."""
    try:
        st = os.stat(path)
        key = (path, st.st_mtime_ns, st.st_size)
        if key in _SHA_CACHE:
            return _SHA_CACHE[key]
        if not path or st.st_size > MAX_HASH_BYTES or not os.path.isfile(path):
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    if len(_SHA_CACHE) > 2048:
        _SHA_CACHE.clear()
    return _SHA_CACHE.setdefault(key, h.hexdigest())


def build_event(
    proc: psutil.Process, source: str, conns: list[dict], cpu: float = 0.0, children: int = 0
) -> dict:
    """One process observation. Raises psutil.Error if the process vanished."""
    with proc.oneshot():
        pid = proc.pid
        cmd = _g(proc.cmdline, [])
        parents = _g(proc.parents, [])
        chain = [_g(p.name, "") for p in parents[:4]]
        ev = {
            "ts_ms": int(time.time() * 1000),
            "kind": "process",
            "source": source,
            "pid": pid,
            "ppid": _g(proc.ppid, 0),
            "start_ms": start_ms(proc),
            "name": proc.name()[:64],
            "exe": (_g(proc.exe, "") or "")[:512],
            "exe_deleted": _exe_deleted(pid),
            "cmdline": mask_cmdline(" ".join(cmd)),
            "argc": len(cmd),
            "cwd": _g(proc.cwd, ""),
            "user": _g(proc.username, ""),
            "uid": _g(lambda: proc.uids().real, -1) if hasattr(proc, "uids") else -1,
            "parent_chain": chain,
            "threads": _g(proc.num_threads, 0),
            "cpu_pct": round(cpu, 1),
            "rss_mb": round(_g(lambda: proc.memory_info().rss, 0) / 1048576, 1),
            # Windows has handles, not fds
            "num_fds": _g(getattr(proc, "num_fds", None) or proc.num_handles, 0),
            "open_files": _g(lambda: open_files(proc), [])[:20],
            "connections": conns[:20],
            "children": children,
        }
        if ev["exe"] and not ev["exe_deleted"] and (sha := exe_sha256(ev["exe"])):
            ev["exe_sha256"] = sha
        if chain:
            ev["parent_name"] = chain[0]
            ev["parent_exe"] = _g(parents[0].exe, "")
        host_ns = _mnt_host(pid)
        if host_ns is not None:
            ev["mnt_ns_host"] = host_ns
        return ev


def open_files(proc: psutil.Process) -> list[str]:
    """Paths the process has open; always [] on Windows, where psutil can block the whole agent
    (it holds the interpreter lock) for minutes: no check-ins, no flows."""
    if sys.platform == "win32":
        return []
    return [f.path for f in proc.open_files()]


class ProcMon:
    def __init__(self, emit, socks: SockTable | None = None) -> None:
        self.emit = emit
        self.socks = socks or SockTable()
        self.own = os.getpid()
        self.state: dict[tuple[int, int], dict] = {}
        self._lock = threading.Lock()
        self._execs: dict[tuple[int, str], int] = {}  # (pid, name) -> start_ms, insertion order
        self._own_kids: dict[int, None] = {}

    def _excluded(self, pid: int, ppids: dict[int, int]) -> bool:
        for _ in range(64):
            if pid == self.own:
                return True
            pid = ppids.get(pid, 0)
            if pid <= 1:
                return False
        return False

    def poll(self) -> list[dict]:
        by_pid = self.socks.refresh()
        procs = [p for p in psutil.process_iter(["pid", "ppid"])]
        ppids = {p.info["pid"]: p.info["ppid"] for p in procs}
        kids = Counter(ppids.values())
        now = time.monotonic()
        out, alive = [], set()
        with self._lock:
            for p in procs:
                pid = p.info["pid"]
                try:
                    key = (pid, start_ms(p))
                    if self._excluded(pid, ppids):
                        continue
                    conns = by_pid.get(pid, [])
                    cpu = p.cpu_percent(None)
                    cur = {
                        "conns": {(c["raddr"], c["rport"]) for c in conns if c["raddr"]},
                        "listen": {c["lport"] for c in conns if c["status"] == "LISTEN"},
                        "threads": p.num_threads(),
                        "deleted": _exe_deleted(pid),
                    }
                    alive.add(key)
                    st = self.state.get(key)
                    why = self._changed(st, cur, cpu, now)
                    if why:
                        out.append(build_event(p, "poll", conns, cpu, kids.get(pid, 0)))
                        self._remember(key, st, cur, now, cpu)
                except _ERR:
                    continue
            for k in set(self.state) - alive:
                del self.state[k]
        if out:
            self.emit(out)
        return out

    def _changed(self, st, cur, cpu, now) -> bool:
        if st is None:
            return len(self.state) < MAX_STATE
        if cpu < HOT_CPU:
            st["hot_since"], st["hot_sent"] = None, False
        elif st["hot_since"] is None:
            st["hot_since"] = now
        if st["hot_since"] is not None and not st["hot_sent"] and now - st["hot_since"] >= HOT_S:
            st["hot_sent"] = True
            return True
        return bool(
            (cur["conns"] - st["conns"])
            or (cur["listen"] - st["listen"])
            or (cur["threads"] >= 2 * max(st["threads"], 1))
            or (cur["deleted"] and not st["deleted"])
        )

    def _remember(self, key, st, cur, now, cpu) -> None:
        old = st or {"conns": set(), "listen": set(), "hot_since": None, "hot_sent": False}
        self.state[key] = {
            **old,
            "conns": set(list(old["conns"] | cur["conns"])[:MAX_SET]),
            "listen": old["listen"] | cur["listen"],
            "threads": cur["threads"],
            "deleted": cur["deleted"],
        }

    def observe_record(self, rec: dict) -> dict | None:
        """An exec seen by an OS event feed (Windows 4688, macOS eslogger): the record carries
        pid, ppid, exe, cmdline, user and ts_ms even when the process is already gone. A live
        process is described in full; a finished one from the record alone."""
        pid, ppid = int(rec.get("pid") or 0), int(rec.get("ppid") or 0)
        with self._lock:
            if pid == self.own or ppid == self.own or ppid in self._own_kids:
                self._own_kids[pid] = None  # our helpers' children (conhost, ...) too
                while len(self._own_kids) > 512:
                    self._own_kids.pop(next(iter(self._own_kids)))
                return None
        try:
            p = psutil.Process(pid)
            # Live and still the same program: describe it in full. A process that has already
            # exec'd something else (bash -c "curl ... | sh; sleep 1" becomes `sleep`) keeps the
            # record's exact command line instead.
            if abs(p.create_time() * 1000 - rec["ts_ms"]) < 2000 and (
                p.name().lower() == (rec.get("name") or "").lower()
            ):  # fmt: skip
                return self.observe_exec(pid)
        except (*_ERR, KeyError):
            pass
        cmd = rec.get("cmdline") or rec.get("exe") or ""
        pexe = rec.get("parent_exe") or ""
        pname = pexe.replace("\\", "/").rsplit("/", 1)[-1]
        ev = {
            "ts_ms": int(rec["ts_ms"]),
            "kind": "process",
            "source": "exec",
            "pid": pid,
            "ppid": ppid,
            "start_ms": int(rec["ts_ms"]),
            "name": (rec.get("name") or "?")[:64],
            "exe": (rec.get("exe") or "")[:512],
            "exe_deleted": False,
            "cmdline": mask_cmdline(cmd),
            "argc": len(cmd.split()),
            "user": (rec.get("user") or "")[:64],
            "uid": -1,
            "parent_chain": [pname[:64]] if pname else [],
            "connections": [],
            "children": 0,
        }
        if pname:
            ev["parent_name"], ev["parent_exe"] = pname[:64], pexe[:512]
        with self._lock:
            if self._seen_exec(pid, ev["name"], ev["start_ms"]):
                return None
        self.emit([ev])
        return ev

    def _seen_exec(self, pid: int, name: str, sms: int) -> bool:
        """Two feeds can report one exec (pid poll fallback + event log): emit it once.
        Keyed by name too, so a Linux exec chain in one process is still reported per step."""
        old = self._execs.get((pid, name))
        if old is not None and abs(old - sms) < 1500:
            return True
        self._execs[(pid, name)] = sms
        while len(self._execs) > 4096:
            self._execs.pop(next(iter(self._execs)))
        return False

    def observe_exec(self, pid: int) -> dict | None:
        """Kernel exec notification: read /proc/<pid> immediately, always emit."""
        try:
            p = psutil.Process(pid)
            if pid == self.own or any(a.pid == self.own for a in p.parents()):
                return None
            ev = build_event(p, "exec", self.socks.by_pid.get(pid, []))
            key = (pid, ev["start_ms"])
        except _ERR:
            return None
        with self._lock:
            if self._seen_exec(pid, ev["name"], ev["start_ms"]):
                return None
            if len(self.state) < MAX_STATE:
                self.state[key] = {
                    "conns": set(),
                    "listen": set(),
                    "threads": ev["threads"],
                    "deleted": ev["exe_deleted"],
                    "hot_since": None,
                    "hot_sent": False,
                }
        self.emit([ev])
        return ev
