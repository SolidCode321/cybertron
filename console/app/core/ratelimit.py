"""Redis fixed-window rate limiting (docs/CONTRACT.md "Rate limiting").

Keys: ``rl:<name>:<identity>:<window index>``. If Redis is unavailable the limiter fails
**open** (logs a warning) so an outage never locks every user out.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import math
import time
from collections.abc import Callable
from functools import lru_cache

import redis
from fastapi import HTTPException, Request, status

from app.core.config import get_settings

log = logging.getLogger("cybertron.ratelimit")

# Monkeypatchable clock (tests move it forward to cross a window boundary).
now: Callable[[], float] = time.time


IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network


@lru_cache(maxsize=8)
def _trusted_networks(spec: str) -> tuple[IPNet, ...]:
    nets: list[IPNet] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            log.warning("ignoring invalid TRUSTED_PROXIES entry %r", part)
    return tuple(nets)


def _parse_ip(value: str) -> IPAddr | None:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _trusted(ip: IPAddr, nets: tuple[IPNet, ...]) -> bool:
    return any(ip.version == net.version and ip in net for net in nets)


def client_ip(request: Request) -> str:
    """The client address used as rate-limit identity (CT-03).

    ``X-Forwarded-For`` is honoured **only** when the direct peer (the TCP socket address) is
    a trusted proxy (``TRUSTED_PROXIES``, default loopback + Docker's bridge ranges, i.e.
    Caddy on the compose network). The header is then walked right to left, skipping trusted
    hops, and the right-most *untrusted* address is the client: entries to its left were
    supplied by the client itself and are never believed. From an untrusted peer the header
    is ignored entirely and the socket address is used. Uvicorn runs with
    ``--no-proxy-headers`` so this function is the single place that interprets the header.
    """
    peer = request.client.host if request.client else ""
    peer_ip = _parse_ip(peer)
    nets = _trusted_networks(get_settings().trusted_proxies)
    if peer_ip is None or not _trusted(peer_ip, nets):
        return str(peer_ip) if peer_ip is not None else (peer[:64] or "unknown")
    candidate = str(peer_ip)
    hops = [h for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        ip = _parse_ip(hop)
        if ip is None:
            break  # garbage from a trusted proxy chain: stop at the last good hop
        candidate = str(ip)
        if not _trusted(ip, nets):
            break
    return candidate


def _identity(value: str) -> str:
    # Emails etc. are hashed so Redis never holds personal data in key names.
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]


def _window(window_s: int) -> tuple[int, int]:
    t = now()
    idx = int(t // window_s)
    retry_after = max(1, math.ceil((idx + 1) * window_s - t))
    return idx, retry_after


def _key(name: str, ident: str, idx: int) -> str:
    return f"rl:{name}:{_identity(ident)}:{idx}"


def too_many(retry_after: int) -> HTTPException:
    return HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "rate_limited",
        headers={"Retry-After": str(retry_after)},
    )


def hit(
    client: redis.Redis, name: str, ident: str, limit: int, window_s: int, cost: int = 1
) -> None:
    """Count one request (``cost`` units); raise 429 once more than ``limit`` units happen in
    the current window."""
    idx, retry_after = _window(window_s)
    key = _key(name, ident, idx)
    try:
        pipe = client.pipeline()
        pipe.incrby(key, cost)
        pipe.expire(key, window_s + 1)
        count = int(pipe.execute()[0])
    except redis.RedisError as exc:
        log.warning("rate limiter unavailable (failing open): %s", exc)
        return
    if count > limit:
        raise too_many(retry_after)


def check(client: redis.Redis, name: str, ident: str, limit: int, window_s: int) -> None:
    """Raise 429 if ``ident`` already reached ``limit`` in this window (does not count)."""
    idx, retry_after = _window(window_s)
    try:
        value = client.get(_key(name, ident, idx))
    except redis.RedisError as exc:
        log.warning("rate limiter unavailable (failing open): %s", exc)
        return
    if value is not None and int(value) >= limit:
        raise too_many(retry_after)


def record(client: redis.Redis, name: str, ident: str, window_s: int) -> None:
    """Count one event (e.g. a failed login) without checking the limit."""
    idx, _ = _window(window_s)
    key = _key(name, ident, idx)
    try:
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.expire(key, window_s + 1)
        pipe.execute()
    except redis.RedisError as exc:
        log.warning("rate limiter unavailable (failing open): %s", exc)


def reset(client: redis.Redis, name: str, ident: str, window_s: int) -> None:
    idx, _ = _window(window_s)
    try:
        client.delete(_key(name, ident, idx))
    except redis.RedisError as exc:
        log.warning("rate limiter unavailable: %s", exc)
