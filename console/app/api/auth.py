"""User accounts: invite-only registration, cookie/bearer sessions, invites, deletion.

See docs/CONTRACT.md "Phase 1c-b additions".
"""

import logging
import secrets
from datetime import UTC, datetime, timedelta

import redis
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import (
    bearer,
    get_current_claims,
    get_current_user,
    request_token,
    session_cookie_name,
)
from app.core import ratelimit, sessions
from app.core.config import get_settings
from app.core.db import get_db
from app.core.passwords import password_problem
from app.core.security import (
    TokenClaims,
    create_access_token,
    decode_access_token,
    hash_password,
    hash_secret,
    verify_password,
)
from app.ingest.stream import get_redis
from app.models import Agent, Alert, EnrollmentToken, Flow, Invite, Rule, User
from app.schemas import (
    DeleteAccountRequest,
    InviteCreated,
    InviteOut,
    LoginRequest,
    RegisterRequest,
    RegistrationOut,
    TokenOut,
    UserOut,
)

router = APIRouter(prefix="/auth", tags=["auth"])

INVITE_PREFIX = "cti_"

log = logging.getLogger("cybertron.auth")

# Verified against when the email is unknown, so timing does not reveal registered accounts.
_DUMMY_HASH = hash_password("cybertron-timing-equaliser")


def _registration_open(db: Session) -> bool:
    """Open iff ALLOW_REGISTRATION or there is no account yet (bootstrap the first one)."""
    if get_settings().allow_registration:
        return True
    return db.scalar(select(User.id).limit(1)) is None


def _set_session_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        session_cookie_name(),
        token,
        max_age=settings.jwt_expire_minutes * 60,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )


def _clear_session_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        session_cookie_name(),
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )


@router.get("/registration", response_model=RegistrationOut)
def registration(db: Session = Depends(get_db)) -> RegistrationOut:
    return RegistrationOut(open=_registration_open(db))


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(
    body: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> User:
    settings = get_settings()
    ratelimit.hit(
        rds, "register", ratelimit.client_ip(request), settings.rate_limit_register_per_hour, 3600
    )
    is_open = _registration_open(db)
    if not is_open and not body.invite_code:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "invite_required")
    problem = password_problem(body.password, body.email)
    if problem is not None:
        raise HTTPException(422, problem)
    if db.scalar(select(User.id).where(User.email == body.email)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")

    user = User(email=body.email, password_hash=hash_password(body.password))
    db.add(user)
    if not is_open:
        assert body.invite_code is not None
        now = datetime.now(UTC)
        db.flush()  # assign user.id
        # Atomic single-use claim, in the same transaction as the new user: a failed insert
        # rolls the claim back so the invite stays usable.
        claimed = db.execute(
            update(Invite)
            .where(
                Invite.code_hash == hash_secret(body.invite_code.strip()),
                Invite.used_at.is_(None),
                Invite.expires_at > now,
            )
            .values(used_at=now, used_by_user_id=user.id)
            .execution_options(synchronize_session=False)
        )
        if claimed.rowcount != 1:
            db.rollback()
            raise HTTPException(status.HTTP_403_FORBIDDEN, "invite_required")
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered") from None
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenOut)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> TokenOut:
    settings = get_settings()
    window = settings.rate_limit_login_failure_window_s
    ip = ratelimit.client_ip(request)
    ratelimit.hit(rds, "login-ip", ip, settings.rate_limit_login_per_minute, 60)
    # CT-02: failed logins are limited per (email, client IP), so someone else's failures
    # from another address cannot lock the owner out; a much higher per-email ceiling still
    # stops guessing distributed over many addresses.
    pair = f"{body.email}|{ip}"
    ratelimit.check(rds, "login-fail", pair, settings.rate_limit_login_failures, window)
    ratelimit.check(
        rds, "login-fail-email", body.email, settings.rate_limit_login_failures_per_email, window
    )

    user = db.scalar(select(User).where(User.email == body.email))
    if user is None:
        verify_password(body.password, _DUMMY_HASH)
        ok = False
    else:
        ok = verify_password(body.password, user.password_hash)
    if not ok or user is None:
        ratelimit.record(rds, "login-fail", pair, window)
        ratelimit.record(rds, "login-fail-email", body.email, window)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")

    # Only this (email, IP) pair is cleared: a success must not wipe an attacker's tally
    # toward the per-email ceiling.
    ratelimit.reset(rds, "login-fail", pair, window)
    token = create_access_token(user.id, user.token_version)
    _set_session_cookie(response, token)
    return TokenOut(access_token=token)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    """End this session: revoke the presented token (CT2-03) and clear the cookie.

    Always 204, also without a (valid) token, so a stale tab can always sign out. Other
    sessions of the same user stay valid (use /auth/logout-all for those). If Redis is down
    the token cannot be recorded as revoked: the cookie is still cleared and a warning logged.
    """
    token, _ = request_token(request, creds)
    claims = decode_access_token(token) if token else None
    if claims is not None:
        sessions.revoke(rds, claims)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_session_cookie(response)
    return response


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
def logout_all(
    auth: tuple[User, TokenClaims] = Depends(get_current_claims),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    """Sign out everywhere: every token issued so far for this user stops working (CT2-03)."""
    user, claims = auth
    db.execute(update(User).where(User.id == user.id).values(token_version=User.token_version + 1))
    db.commit()
    sessions.revoke(rds, claims)  # belt and braces for this very token
    log.info("user %s signed out of all sessions", user.id)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_session_cookie(response)
    return response


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user


@router.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
def delete_me(
    body: DeleteAccountRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Delete the account and everything it owns (GDPR erasure)."""
    if not verify_password(body.password, user.password_hash):
        # 403, not 401: the session is fine, only the confirmation password is wrong.
        raise HTTPException(status.HTTP_403_FORBIDDEN, "invalid_password")
    uid = user.id
    # Explicit deletes in dependency order (the FKs also cascade on Postgres; this keeps
    # SQLite, which does not enforce FKs by default, consistent too).
    db.execute(delete(Alert).where(Alert.user_id == uid))
    db.execute(delete(Flow).where(Flow.user_id == uid))
    db.execute(delete(Rule).where(Rule.user_id == uid))
    db.execute(delete(EnrollmentToken).where(EnrollmentToken.user_id == uid))
    db.execute(delete(Invite).where(Invite.user_id == uid))
    db.execute(update(Invite).where(Invite.used_by_user_id == uid).values(used_by_user_id=None))
    db.execute(delete(Agent).where(Agent.user_id == uid))
    db.execute(delete(User).where(User.id == uid))
    db.commit()
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_session_cookie(response)
    return response


@router.post("/invites", response_model=InviteCreated, status_code=status.HTTP_201_CREATED)
def create_invite(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> InviteCreated:
    settings = get_settings()
    code = INVITE_PREFIX + secrets.token_urlsafe(16)
    expires_at = datetime.now(UTC) + timedelta(days=settings.invite_ttl_days)
    db.add(Invite(user_id=user.id, code_hash=hash_secret(code), expires_at=expires_at))
    db.commit()
    return InviteCreated(
        code=code,
        expires_at=expires_at,
        invite_url=f"{settings.public_base}/#/register?invite={code}",
    )


@router.get("/invites", response_model=list[InviteOut])
def list_invites(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> list[Invite]:
    return list(
        db.scalars(
            select(Invite)
            .where(
                Invite.user_id == user.id,
                Invite.used_at.is_(None),
                Invite.expires_at > datetime.now(UTC),
            )
            .order_by(Invite.created_at.desc())
        ).all()
    )
