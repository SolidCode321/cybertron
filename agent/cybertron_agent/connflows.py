"""Connection-table flows: the fallback when packet capture is unavailable (Windows without
Npcap; macOS if libpcap cannot open the interface).

The OS socket table is sampled every second and each connection's lifetime becomes one
FlowRecord with the same schema as nfstream's. What is approximate (README "Flows per OS"):
* only connections that exist at a sample are seen (sub-second ones can be missed);
* packet/byte counts are exact per direction on Windows (TCP extended statistics, counted from
  the first sample on) and 0 elsewhere; no per-packet statistics, so no ``features``;
* connections without a remote end (most UDP) and loopback traffic are not reported.
Every record carries ``"capture": "conntable"`` (ignored by today's console) and the owning
process, which is known here directly.
"""

from __future__ import annotations

import ipaddress
import logging
import sys
import time
from collections.abc import Iterator

import psutil

log = logging.getLogger(__name__)

SAMPLE_S = 1.0
_SKIP = {"LISTEN", "NONE"}


def _addr(a: str) -> str:
    a = a.split("%")[0]
    if a.startswith("::ffff:") and "." in a:  # dual-stack socket talking IPv4
        return a[7:]
    return a


def _loopback(a: str) -> bool:
    try:
        return ipaddress.ip_address(_addr(a)).is_loopback
    except ValueError:
        return True


def snapshot() -> tuple[list[tuple], set[int]]:
    """([(proto, laddr, lport, raddr, rport, status, pid)], listening local ports)."""
    rows: list[tuple] = []
    listening: set[int] = set()
    try:
        conns = [(c, c.pid) for c in psutil.net_connections("inet")]
    except psutil.AccessDenied:  # macOS without root: the agent user's own processes only
        conns = []
        for p in psutil.process_iter():
            try:
                conns += [(c, p.pid) for c in p.net_connections("inet")]
            except (psutil.Error, OSError):
                continue
    for c, pid in conns:
        if not c.laddr:
            continue
        if c.status == "LISTEN":
            listening.add(c.laddr.port)
        if not c.raddr or c.status in _SKIP or _loopback(c.raddr.ip):
            continue
        proto = 6 if c.type == 1 else 17
        rows.append((proto, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port, c.status, pid))
    return rows, listening


def _proc(pid: int | None) -> dict | None:
    if not pid:
        return None
    try:
        p = psutil.Process(pid)
        return {"pid": pid, "name": p.name()[:64], "exe": (p.exe() or "")[:512]}
    except (psutil.Error, OSError):
        return {"pid": pid, "name": "", "exe": ""}


def to_record(key: tuple, f: dict) -> dict:
    proto, laddr, lport, raddr, rport = key
    c, b = f.get("c") or {}, f.get("base") or {}
    po, bo, pi, bi = (
        max(0, int(c.get(k, 0)) - int(b.get(k, 0)))
        for k in ("packets_out", "bytes_out", "packets_in", "bytes_in")
    )
    laddr, raddr = _addr(laddr), _addr(raddr)
    if f["inbound"]:
        src, sport, dst, dport, s2d, d2s = raddr, rport, laddr, lport, (pi, bi), (po, bo)
    else:
        src, sport, dst, dport, s2d, d2s = laddr, lport, raddr, rport, (po, bo), (pi, bi)
    start, end = f["start"], max(f["last"], f["start"])
    rec = {
        "flow_start_ms": start,
        "flow_end_ms": end,
        "src_ip": src,
        "src_port": sport,
        "dst_ip": dst,
        "dst_port": dport,
        "protocol": proto,
        "ip_version": 6 if ":" in dst else 4,
        "bidirectional_packets": s2d[0] + d2s[0],
        "bidirectional_bytes": s2d[1] + d2s[1],
        "src2dst_packets": s2d[0],
        "src2dst_bytes": s2d[1],
        "dst2src_packets": d2s[0],
        "dst2src_bytes": d2s[1],
        "duration_ms": end - start,
        "capture": "conntable",
    }
    if f.get("proc"):
        rec["process"] = f["proc"]
    return rec


def _stats():
    if sys.platform != "win32":
        return None
    try:
        from cybertron_agent.platforms.windows import TcpEStats

        return TcpEStats()
    except Exception as exc:  # pragma: no cover - Windows only
        log.warning("TCP statistics unavailable (%s); flows will carry no byte counts", exc)
        return None


def conntable_flows(
    active_timeout: int = 120, sample_s: float = SAMPLE_S, snap=snapshot, stats=None, sleep=None
) -> Iterator[dict]:
    """Yield FlowRecords forever: a flow ends when its connection leaves the table, or is
    exported (and restarted) every ``active_timeout`` seconds like nfstream does."""
    stats = _stats() if stats is None else stats or None
    sleep = sleep or time.sleep
    flows: dict[tuple, dict] = {}
    log.info("connection-table flow collector running (sample every %.1fs)", sample_s)
    while True:
        now = int(time.time() * 1000)
        rows, listening = snap()
        seen = set()
        for proto, laddr, lport, raddr, rport, _status, pid in rows:
            key = (proto, laddr, lport, raddr, rport)
            seen.add(key)
            f = flows.get(key)
            if f is None:
                f = flows[key] = {"start": now, "inbound": lport in listening, "proc": _proc(pid)}
            f["last"] = now
            if stats and proto == 6:
                c = stats.read(laddr, lport, raddr, rport)
                if c:
                    f["c"] = c
        for key in list(flows):
            f = flows[key]
            if key not in seen:
                yield to_record(key, flows.pop(key))
                if stats:
                    stats.forget(key[1:])
            elif now - f["start"] >= active_timeout * 1000:
                yield to_record(key, f)
                flows[key] = {**f, "start": now, "base": f.get("c")}
        sleep(sample_s)
