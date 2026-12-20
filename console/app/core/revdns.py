"""Best-effort reverse DNS (PTR) for the websites view: puts a name on destinations that
carried no TLS SNI (QUIC/HTTP3, plain-IP connections). Bounded cache, short deadline, never
raises and never blocks the request past ``deadline_s`` (a hung resolver thread is abandoned).
"""

from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FTimeout

_CACHE: dict[str, tuple[float, str | None]] = {}  # ip -> (cached_at, hostname|None)
TTL_S = 3600.0
MAX_CACHE = 4096


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        a.is_private
        or a.is_loopback
        or a.is_link_local
        or a.is_multicast
        or a.is_unspecified
        or a.is_reserved
    )


def _lookup(ip: str) -> str | None:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, IndexError):
        return None
    return name.rstrip(".") or None


def resolve(
    ips: list[str], deadline_s: float = 1.5, workers: int = 8, lookup=_lookup
) -> dict[str, str]:
    """{ip: hostname} for the public ips that resolve within ``deadline_s`` total. Cached;
    a timed-out lookup is left uncached so a later call can retry it."""
    now = time.monotonic()
    out: dict[str, str] = {}
    todo: list[str] = []
    for ip in dict.fromkeys(ips):
        if not _public(ip):
            continue
        hit = _CACHE.get(ip)
        if hit and now - hit[0] < TTL_S:
            if hit[1]:
                out[ip] = hit[1]
        else:
            todo.append(ip)
    if todo:
        ex = ThreadPoolExecutor(max_workers=min(workers, len(todo)))
        futs = {ex.submit(lookup, ip): ip for ip in todo}
        end = time.monotonic() + deadline_s
        for fut, ip in futs.items():
            try:
                name = fut.result(timeout=max(0.0, end - time.monotonic()))
            except FTimeout:
                continue  # resolver too slow this time; thread is abandoned, retry next call
            except Exception:  # pragma: no cover - lookup already swallows its own errors
                name = None
            _CACHE[ip] = (time.monotonic(), name)
            if name:
                out[ip] = name
        ex.shutdown(wait=False)
    if len(_CACHE) > MAX_CACHE:
        for k in list(_CACHE)[: len(_CACHE) - MAX_CACHE]:
            _CACHE.pop(k, None)
    return out
