"""Redis fixed-window rate limiting (docs/CONTRACT.md "Rate limiting").

Keys: ``rl:<name>:<identity>:<window index>``. If Redis is unavailable the limiter fails
**open** (logs a warning) so an outage never locks every user out.
"""

from __future__ import annotations

import hashlib
import logging
import math
import time
from collections.abc import Callable

import redis
from fastapi import HTTPException, Request, status

log = logging.getLogger("cybertron.ratelimit")

# Monkeypatchable clock (tests move it forward to cross a window boundary).
now: Callable[[], float] = time.time


def client_ip(request: Request) -> str:
    """Left-most X-Forwarded-For entry (set by Caddy), else the socket peer address."""
    xff = request.headers.get("x-forwarded-for", "")
    first = xff.split(",")[0].strip()
    if first:
        return first[:64]
    return request.client.host if request.client else "unknown"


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


def hit(client: redis.Redis, name: str, ident: str, limit: int, window_s: int) -> None:
    """Count one request; raise 429 once more than ``limit`` happen in the current window."""
    idx, retry_after = _window(window_s)
    key = _key(name, ident, idx)
    try:
        pipe = client.pipeline()
        pipe.incr(key)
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
