"""Server-side revocation of user JWTs (CT2-03).

Two mechanisms, both checked by ``app.api.deps.get_current_user``:

* **Single session** (``POST /auth/logout``): the token's ``jti`` is stored in Redis as
  ``revoked_jti:<jti>`` with a TTL equal to the token's remaining lifetime, so the denylist
  never grows beyond the set of still-unexpired revoked tokens.
* **All sessions** (``POST /auth/logout-all``): ``users.token_version`` is incremented; every
  token carries the version it was issued with (``tv`` claim) and is refused once it is stale.
  Durable (Postgres), so it survives a Redis flush.

Trade-off (documented in docs/CONTRACT.md): if Redis is unreachable, logout still clears the
cookie but cannot record the jti (a WARNING is logged), and the revocation check fails
**open** (a warning, the token is accepted) - consistent with the rate limiter, so a Redis
outage never logs every user out. "Sign out everywhere" does not depend on Redis.
"""

from __future__ import annotations

import logging
import time

import redis

from app.core.security import TokenClaims

log = logging.getLogger("cybertron.sessions")

REVOKED_PREFIX = "revoked_jti:"


def _key(jti: str) -> str:
    return REVOKED_PREFIX + jti


def revoke(client: redis.Redis, claims: TokenClaims) -> bool:
    """Denylist one token until it expires. Returns False if Redis was unavailable."""
    ttl = int(claims.exp - time.time()) + 1
    if ttl <= 0:
        return True  # already expired: nothing to revoke
    try:
        client.set(_key(claims.jti), "1", ex=ttl)
    except redis.RedisError as exc:
        log.warning("session revocation store unavailable; logout is cookie-only: %s", exc)
        return False
    return True


def is_revoked(client: redis.Redis, jti: str) -> bool:
    try:
        return bool(client.exists(_key(jti)))
    except redis.RedisError as exc:
        log.warning("session revocation store unavailable (failing open): %s", exc)
        return False
