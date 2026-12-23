"""Connection-table flows: the fallback when packet capture is unavailable (Windows without
Npcap; macOS if libpcap cannot open the interface).

The OS socket table is sampled every second and each connection's lifetime becomes one
FlowRecord with the same schema as nfstream's. What is approximate (README "Flows per OS"):
* only connections that exist at a sample are seen (sub-second ones can be missed);
* packet/byte counts are exact per direction on Windows (TCP extended statistics, counted from
  the first sample on) and 0 elsewhere; no per-packet statistics, so no ``features``;
* connections without a remote end (most UDP) and loopback traffic are not reported.
On Windows the firewall's connection log (events 5156/5157, see winevents.ConnAuditWatch) fills
the first and last gap: a connection the table never showed (sub-second TCP, UDP) or an inbound
probe the firewall blocked becomes a zero-length record with ``"capture": "wfp"``.
Every table record carries ``"capture": "conntable"`` (the console's rules use it) and the owning
process, which is known here directly.
"""

from __future__ import annotations

import ipaddress
import logging
import sys
import time
from collections.abc import Iterator

import psutil

from cybertron_agent.dnsnames import fill_name
from cybertron_agent.winsni import conn_key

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


def _norm(key: tuple) -> tuple:
    proto, laddr, lport, raddr, rport = key
    return (proto, _addr(laddr), lport, _addr(raddr), rport)


def _skip_ip(a: str) -> bool:
    try:
        ip = ipaddress.ip_address(_addr(a))
    except ValueError:
        return True
    return ip.is_loopback or ip.is_unspecified or ip.is_multicast or a == "255.255.255.255"


def local_ips() -> set[str]:
    try:
        return {
            _addr(a.address) for addrs in psutil.net_if_addrs().values() for a in addrs
            if a.family in (2, 23, 30)  # AF_INET, AF_INET6 (Windows 23, macOS 30)
        }  # fmt: skip
    except Exception:
        return set()


def wfp_key(ev: dict, local: set[str]) -> tuple:
    """(proto, local ip, local port, remote ip, remote port) of a 5156/5157 event. The event's
    Source is the local end; the address list only overrides it when it clearly says otherwise."""
    src, dst = _addr(ev["src"]), _addr(ev["dst"])
    if dst in local and src not in local:
        return (ev["proto"], dst, ev["dport"], src, ev["sport"])
    return (ev["proto"], src, ev["sport"], dst, ev["dport"])


def wfp_record(ev: dict, key: tuple) -> dict:
    proto, laddr, lport, raddr, rport = key
    if ev["inbound"]:
        src, sport, dst, dport = raddr, rport, laddr, lport
    else:
        src, sport, dst, dport = laddr, lport, raddr, rport
    ts = int(ev["ts_ms"])
    rec = {
        "flow_start_ms": ts,
        "flow_end_ms": ts,
        "src_ip": src,
        "src_port": sport,
        "dst_ip": dst,
        "dst_port": dport,
        "protocol": proto,
        "ip_version": 6 if ":" in dst else 4,
        # Sizes are unknown; a blocked probe is one unanswered packet.
        "bidirectional_packets": 1 if ev["blocked"] else 0,
        "bidirectional_bytes": 0,
        "duration_ms": 0,
        "capture": "wfp",
    }
    if ev["blocked"]:
        rec.update(src2dst_packets=1, src2dst_bytes=0, dst2src_packets=0, dst2src_bytes=0)
        rec["blocked"] = True
    proc = _proc(ev["pid"]) if ev.get("pid") else None
    if proc is not None and not proc["exe"] and ev.get("app"):
        proc = {**proc, "name": ev["app"].replace("/", "\\").rsplit("\\", 1)[-1][:64],
                "exe": ev["app"][:512]}  # fmt: skip
    if proc:
        rec["process"] = proc
    return rec


def _named(rec: dict, names) -> dict:
    if names is None:
        return rec
    conn = conn_key(rec["src_port"], rec["dst_ip"])
    name = names.get(conn) or names.get(rec["dst_ip"])
    if name:
        names.put(conn, name)  # a long connection keeps one name across its exports
    return fill_name(rec, name)


WFP_DELAY_MS = 1500  # an event waits this long, so the table has had a sample to show it
RECENT_MS = 10_000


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
    active_timeout: int = 120,
    sample_s: float = SAMPLE_S,
    snap=snapshot,
    stats=None,
    sleep=None,
    wfp=None,
    local=local_ips,
    names=None,
) -> Iterator[dict]:
    """Yield FlowRecords forever: a flow ends when its connection leaves the table, or is
    exported (and restarted) every ``active_timeout`` seconds like nfstream does. ``wfp``
    (anything with ``drain() -> [event]``) adds the connections the table did not show;
    ``names`` (a dnsnames.NameMap) names each flow: by its connection (winsni), else address."""
    stats = _stats() if stats is None else stats or None
    sleep = sleep or time.sleep
    flows: dict[tuple, dict] = {}
    pending: list[dict] = []
    recent: dict[tuple, int] = {}  # normalized key -> when it was last reported or seen
    addrs: set[str] = set()
    addrs_at = 0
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
                yield _named(to_record(key, flows.pop(key)), names)
                recent[_norm(key)] = now
                if stats:
                    stats.forget(key[1:])
            elif now - f["start"] >= active_timeout * 1000:
                yield _named(to_record(key, f), names)
                flows[key] = {**f, "start": now, "base": f.get("c")}
        if wfp is not None:
            if now - addrs_at > 60_000:
                addrs, addrs_at = local(), now
            pending += wfp.drain()
            live = {_norm(k) for k in flows}
            keep = []
            for ev in pending:
                if ev["ts_ms"] > now - WFP_DELAY_MS:
                    keep.append(ev)
                    continue
                if _skip_ip(ev["src"]) or _skip_ip(ev["dst"]):
                    continue
                key = wfp_key(ev, addrs)
                if key in recent or (not ev["blocked"] and key in live):
                    continue  # already reported by the table, or a retry of the same probe
                recent[key] = now
                yield _named(wfp_record(ev, key), names)
            pending = keep
        for k in [k for k, t in recent.items() if now - t > RECENT_MS]:
            del recent[k]
        sleep(sample_s)
