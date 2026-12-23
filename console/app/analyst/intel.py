"""Free threat-intel feeds (no keys), refreshed every 6 h into Redis; lookups for incidents.

Per feed: ``intel:<feed>`` (set of IPs / domains) and ``intel:<feed>:cidrs`` (JSON list).
A failing feed is logged and skipped (old data stays); nothing here may break detection.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
import urllib.request

import redis

log = logging.getLogger("cybertron.intel")

MAX_BYTES = 8 * 1024 * 1024
TIMEOUT_S = 20
INTERVAL_S = 6 * 3600
# feed -> (url, kind): ips = one IP/CIDR per line, drop = Spamhaus "cidr ; sbl", hosts = hostfile
FEEDS = {
    "feodo": ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "ips"),
    "firehol_level1": (
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "ips",
    ),
    "spamhaus_drop": ("https://www.spamhaus.org/drop/drop.txt", "drop"),
    # abuse.ch's own export needs an account key since 2026-10-21; this CC0 copy does not
    "urlhaus": (
        "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt",
        "hosts",
    ),
}
_cache: dict[str, tuple[str, list]] = {}  # feed -> (stamp, parsed networks)


def parse(kind: str, text: str) -> tuple[set[str], list[str]]:
    """Feed text -> (exact IPs or domains, CIDR strings). Bad lines are ignored."""
    singles: set[str] = set()
    cidrs: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip() if kind != "hosts" else line.strip()
        if not line or line.startswith("#"):
            continue
        if kind == "hosts":
            parts = line.split()
            if len(parts) >= 2 and parts[0] in ("127.0.0.1", "0.0.0.0"):  # noqa: S104
                singles.add(parts[1].lower().rstrip("."))
            continue
        tok = line.split()[0]
        try:
            if "/" in tok:
                cidrs.append(str(ipaddress.ip_network(tok, strict=False)))
            else:
                singles.add(str(ipaddress.ip_address(tok)))
        except ValueError:
            continue
    return singles, cidrs


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "cybertron-intel"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:  # noqa: S310
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("feed too large")
    return data.decode("utf-8", "replace")


def refresh(rds: redis.Redis, fetch=_fetch) -> dict[str, int]:
    """Download every feed; returns entries stored per feed (failed feeds are omitted)."""
    out: dict[str, int] = {}
    for name, (url, kind) in FEEDS.items():
        try:
            singles, cidrs = parse(kind, fetch(url))
            if not singles and not cidrs:
                raise ValueError("no entries")
            pipe = rds.pipeline()
            pipe.delete(f"intel:{name}")
            if singles:
                pipe.sadd(f"intel:{name}", *singles)
            pipe.set(f"intel:{name}:cidrs", json.dumps(cidrs))
            pipe.execute()
            out[name] = len(singles) + len(cidrs)
        except Exception as exc:  # noqa: BLE001 - feeds fail all the time; keep old data
            log.warning("intel feed %s failed: %s", name, str(exc)[:200])
    return out


def _nets(rds: redis.Redis, name: str) -> list:
    raw = rds.get(f"intel:{name}:cidrs")
    raw = raw.decode() if isinstance(raw, bytes) else raw
    stamp = str(len(raw or ""))  # cheap change detector
    hit = _cache.get(name)
    if hit and hit[0] == stamp:
        return hit[1]
    nets = [ipaddress.ip_network(c) for c in json.loads(raw or "[]")]
    _cache[name] = (stamp, nets)
    return nets


def lookup(rds: redis.Redis, ips: list[str], domains: list[str]) -> list[dict[str, str]]:
    """Intel hits for these IPs / domains: [{entity, feed}]."""
    hits: list[dict[str, str]] = []
    try:
        for name, (_u, kind) in FEEDS.items():
            if kind == "hosts":
                for d in domains:
                    parts = d.lower().split(".")
                    cands = {".".join(parts[i:]) for i in range(max(len(parts) - 1, 1))}
                    if any(rds.sismember(f"intel:{name}", c) for c in cands):
                        hits.append({"entity": d, "feed": name})
                continue
            nets = None
            for ip in ips:
                if rds.sismember(f"intel:{name}", ip):
                    hits.append({"entity": ip, "feed": name})
                    continue
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                nets = _nets(rds, name) if nets is None else nets
                if any(addr in n for n in nets if n.version == addr.version):
                    hits.append({"entity": ip, "feed": name})
    except Exception:  # noqa: BLE001 - enrichment is optional
        log.exception("intel lookup failed")
    return hits


def intel_loop(stop: threading.Event, rds: redis.Redis, interval_s: float = INTERVAL_S) -> None:
    while not stop.is_set():
        try:
            log.info("intel refresh: %s", refresh(rds))
        except Exception:
            log.exception("intel refresh failed")
        stop.wait(interval_s)
