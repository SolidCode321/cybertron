"""Authentication dependencies: user (JWT bearer or session cookie) and agent (``ctk_`` key).

Cookie-authenticated state-changing requests must carry ``X-CyberTron-CSRF: 1`` (a custom
header cannot be sent cross-site without CORS, which the API never grants). Bearer requests
are exempt: browsers never attach them automatically.
"""

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.security import AGENT_KEY_PREFIX, decode_access_token, hash_secret
from app.models import Agent, User

_bearer = HTTPBearer(auto_error=False)

SESSION_COOKIE = "ct_session"
CSRF_HEADER = "X-CyberTron-CSRF"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if creds is not None:
        token = creds.credentials
    else:
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            raise _unauthorized("Not authenticated")
        if request.method in UNSAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "csrf")
    user_id = decode_access_token(token)
    if user_id is None:
        raise _unauthorized("Invalid or expired token")
    user = db.get(User, user_id)
    if user is None:
        raise _unauthorized("User no longer exists")
    return user


def get_current_agent(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> Agent:
    if creds is None or not creds.credentials.startswith(AGENT_KEY_PREFIX):
        raise _unauthorized("Agent API key required")
    agent = db.scalar(select(Agent).where(Agent.key_hash == hash_secret(creds.credentials)))
    if agent is None or agent.revoked_at is not None:
        raise _unauthorized("Invalid or revoked agent key")
    return agent
