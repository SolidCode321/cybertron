"""BETH dataset adapter: kernel-event CSVs -> one process-shaped HostEvent per process instance.

Columns: timestamp, processId, threadId, parentProcessId, userId, mountNamespace, processName,
hostName, eventId, eventName, stackAddresses, argsNum, returnValue, args, sus, evil.
Processes are keyed by (hostName, processId, processName). Label = any evil==1; ``sus`` kept too.
Only the stdlib is used (streamed row by row, so multi-hundred-MB files are fine).
"""

from __future__ import annotations

import ast
import csv
import socket
import struct
from collections.abc import Iterable
from pathlib import Path

HOST_MNT_NS = 4026531840
OPEN_EVENTS = {"open", "openat", "creat", "security_file_open"}
FORK_EVENTS = {"clone", "fork", "vfork"}


def _args(raw: str) -> list[dict]:
    try:
        v = ast.literal_eval(raw)
    except (ValueError, SyntaxError):
        return []
    return [a for a in v if isinstance(a, dict)] if isinstance(v, list) else []


def _arg(args: list[dict], *names: str):
    for a in args:
        if a.get("name") in names:
            return a.get("value")
    return None


def _sockaddr(v) -> tuple[str, int] | None:
    """BETH renders sockaddr as dict {'sa_family': 'AF_INET', 'sin_port': '80', 'sin_addr': ...}."""
    if not isinstance(v, dict) or "AF_INET" not in str(v.get("sa_family", "")):
        return None
    try:
        port = int(str(v.get("sin_port")).strip("'\" "))
        addr = str(v.get("sin_addr", "")).strip("'\" ")
        if addr.isdigit():  # numeric form
            addr = socket.inet_ntoa(struct.pack("<I", int(addr) & 0xFFFFFFFF))
        return addr, port
    except (ValueError, struct.error, OSError):
        return None


def _new(host: str, row: dict) -> dict:
    return {
        "kind": "process", "source": "beth", "host": host,
        "pid": int(row["processId"]), "ppid": int(row["parentProcessId"]),
        "uid": int(row["userId"]), "name": row["processName"],
        "mnt_ns_host": int(row.get("mountNamespace") or HOST_MNT_NS) == HOST_MNT_NS,
        "argc": 0, "open_files": [], "connections": [], "children": 0,
        "_threads": set(), "_n_open": 0, "label": 0, "sus": 0,
    }  # fmt: skip


def aggregate(rows: Iterable[dict]) -> list[dict]:
    procs: dict[tuple, dict] = {}
    for row in rows:
        try:
            key = (row["hostName"], row["processId"], row["processName"])
            p = procs.get(key)
            if p is None:
                p = procs[key] = _new(row["hostName"], row)
            p["_threads"].add(row.get("threadId") or 0)  # per-host 2021may files lack threadId
            if str(row["evil"]).strip() == "1":
                p["label"] = 1
            if str(row["sus"]).strip() == "1":
                p["sus"] = 1
            ev = row["eventName"]
            if ev == "execve":
                a = _args(row["args"])
                p["argc"] = int(row.get("argsNum") or 0)
                p["exe"] = str(_arg(a, "pathname", "filename") or "")
                argv = _arg(a, "argv")
                if isinstance(argv, list | tuple):
                    p["cmdline"] = " ".join(map(str, argv))
            elif ev in OPEN_EVENTS:
                p["_n_open"] += 1
                path = _arg(_args(row["args"]), "pathname", "filename")
                if path and len(p["open_files"]) < 20:
                    p["open_files"].append(str(path))
            elif ev == "connect":
                sa = _sockaddr(_arg(_args(row["args"]), "addr", "uservaddr"))
                if sa and len(p["connections"]) < 20:
                    p["connections"].append({"proto": "tcp", "raddr": sa[0], "rport": sa[1]})
            elif ev in FORK_EVENTS:
                p["children"] += 1
        except (KeyError, ValueError, TypeError):
            continue  # malformed row
    names = {(p["host"], str(p["pid"])): p["name"] for p in procs.values()}
    out = []
    for p in procs.values():
        p["threads"] = len(p.pop("_threads"))
        p["n_open_files"] = p.pop("_n_open")
        p["parent_name"] = names.get((p["host"], str(p["ppid"])), "")
        out.append(p)
    return out


def load_beth(path: str | Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        return aggregate(csv.DictReader(f))


def load_beth_dir(d: str | Path) -> list[dict]:
    """All BETH CSVs in ``d`` pooled; host names are prefixed by split so hosts never collide."""
    out = []
    for p in sorted(Path(d).glob("*.csv")):
        if p.stem.endswith("-dns"):
            continue
        for ev in load_beth(p):
            ev["host"] = f"{p.stem}:{ev['host']}"
            out.append(ev)
    return out
