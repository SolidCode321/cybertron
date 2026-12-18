"""Authentication dependencies: user (JWT bearer or session cookie) and agent (``ctk_`` key).

Cookie-authenticated state-changing requests must carry ``X-CyberTron-CSRF: 1`` (a custom
header cannot be sent cross-site without CORS, which the API never grants). Bearer requests
are exempt: browsers never attach them automatically.
"""

import uuid
from dataclasses import dataclass

import redis
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import sessions
from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import AGENT_KEY_PREFIX, TokenClaims, decode_access_token, hash_secret
from app.ingest.stream import get_redis
from app.models import Agent, HouseholdMember, User

bearer = HTTPBearer(auto_error=False)

# Dev (http) cookie name. Over https the cookie is ``__Host-ct_session`` (CT2-04): the prefix
# makes the browser enforce Secure, Path=/ and no Domain, i.e. the cookie is locked to the
# console's exact host.
SESSION_COOKIE = "ct_session"
SECURE_SESSION_COOKIE = "__Host-ct_session"
CSRF_HEADER = "X-CyberTron-CSRF"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def session_cookie_name() -> str:
    return SECURE_SESSION_COOKIE if get_settings().cookie_secure else SESSION_COOKIE


def request_token(
    request: Request, creds: HTTPAuthorizationCredentials | None
) -> tuple[str | None, bool]:
    """The user token presented (bearer first, else the session cookie) + whether it came
    from the cookie (cookie requests need the CSRF header for state changes)."""
    if creds is not None:
        return creds.credentials, False
    return request.cookies.get(session_cookie_name()) or None, True


def get_current_claims(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> tuple[User, TokenClaims]:
    token, from_cookie = request_token(request, creds)
    if not token:
        raise _unauthorized("Not authenticated")
    if from_cookie and request.method in UNSAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "csrf")
    claims = decode_access_token(token)
    if claims is None:
        raise _unauthorized("Invalid or expired token")
    user = db.get(User, claims.user_id)
    if user is None:
        raise _unauthorized("User no longer exists")
    if user.disabled_at is not None:
        raise _unauthorized("account_disabled")
    # CT2-03: server-side revocation - "sign out everywhere" (token_version) and single
    # logout (jti denylist in Redis).
    if claims.token_version != user.token_version or sessions.is_revoked(rds, claims.jti):
        raise _unauthorized("Session has been signed out")
    return user, claims


def get_current_user(
    auth: tuple[User, TokenClaims] = Depends(get_current_claims),
) -> User:
    return auth[0]


@dataclass(frozen=True)
class Tenant:
    """Who is asking and in which household (docs/CONTRACT.md "Households")."""

    user: User
    owner_id: uuid.UUID  # every tenant column (agents.user_id, ...) holds this
    role: str  # owner | admin | viewer
    plan: str  # the owner's plan (app.core.plans)

    @property
    def writer(self) -> bool:
        return self.role != "viewer"


def household_of(db: Session, user_id: uuid.UUID) -> tuple[uuid.UUID, str]:
    """(owner_id, role) of a user: their membership, else their own household."""
    m = db.scalar(select(HouseholdMember).where(HouseholdMember.user_id == user_id))
    return (m.owner_id, m.role) if m is not None else (user_id, "owner")


def get_tenant(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Tenant:
    owner_id, role = household_of(db, user.id)
    owner = user if owner_id == user.id else db.get(User, owner_id)
    if owner is None or owner.disabled_at is not None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account_disabled")
    return Tenant(user, owner_id, role, owner.plan)


def require_writer(tenant: Tenant = Depends(get_tenant)) -> Tenant:
    if not tenant.writer:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "read_only")
    return tenant


def get_current_agent(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> Agent:
    if creds is None or not creds.credentials.startswith(AGENT_KEY_PREFIX):
        raise _unauthorized("Agent API key required")
    agent = db.scalar(select(Agent).where(Agent.key_hash == hash_secret(creds.credentials)))
    if agent is None or agent.revoked_at is not None:
        raise _unauthorized("Invalid or revoked agent key")
    owner = db.get(User, agent.user_id)
    if owner is None or owner.disabled_at is not None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account_disabled")
    return agent
