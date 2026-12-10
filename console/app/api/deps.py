"""Authentication dependencies: user (JWT bearer) and agent (``ctk_`` API key bearer)."""

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.security import AGENT_KEY_PREFIX, decode_access_token, hash_secret
from app.models import Agent, User

_bearer = HTTPBearer(auto_error=False)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise _unauthorized("Not authenticated")
    user_id = decode_access_token(creds.credentials)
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
