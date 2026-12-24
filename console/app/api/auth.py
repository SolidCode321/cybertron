"""User accounts: registration, cookie/bearer sessions, invites, deletion, email
verification, password reset/change, email change, profile and TOTP 2FA.

See docs/CONTRACT.md "Phase 1c-b additions" and "Phase 2 — SaaS / Accounts".
"""

import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import redis
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import (
    Tenant,
    bearer,
    get_current_claims,
    get_current_user,
    household_of,
    request_token,
    require_writer,
    session_cookie_name,
)
from app.core import audit, mailer, ratelimit, sessions, totp
from app.core.config import get_settings
from app.core.db import get_db
from app.core.passwords import password_problem
from app.core.security import (
    TokenClaims,
    create_access_token,
    decode_access_token,
    hash_password,
    hash_secret,
    new_secret,
    verify_password,
)
from app.ingest.stream import get_redis
from app.models import (
    Agent,
    AuditEvent,
    EnrollmentToken,
    EntityFeedback,
    HouseholdMember,
    Incident,
    Invite,
    NotificationPrefs,
    Rule,
    User,
    UserToken,
    Webhook,
)
from app.retention import erase_agent
from app.schemas import (
    DeleteAccountRequest,
    EmailChange,
    EmailRequest,
    InviteCreated,
    InviteOut,
    LoginRequest,
    MeOut,
    MePatch,
    PasswordChange,
    PasswordResetConfirm,
    RecoveryCodesOut,
    RegisterRequest,
    RegistrationOut,
    TokenOut,
    TokenRequest,
    TotpCode,
    TotpDisable,
    TotpSetupOut,
    UserOut,
)

router = APIRouter(prefix="/auth", tags=["auth"])

INVITE_PREFIX = "cti_"
VERIFY_PREFIX = "ctv_"
RESET_PREFIX = "ctr_"
VERIFY_TTL = timedelta(hours=48)
RESET_TTL = timedelta(hours=1)
# Contract rate limits (per hour).
RESEND_PER_HOUR = 3  # verification / email-change mails per user
RESET_PER_HOUR = 5  # password-reset requests per IP and per email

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


def claim_invite(
    db: Session, code: str, user_id: uuid.UUID, household_only: bool = False
) -> Invite | None:
    """Atomic single-use claim of an invite code for ``user_id`` (the caller commits).
    Never lets someone claim an invite into their own household."""
    now = datetime.now(UTC)
    code_hash = hash_secret(code.strip())
    stmt = update(Invite).where(
        Invite.code_hash == code_hash,
        Invite.used_at.is_(None),
        Invite.expires_at > now,
        Invite.user_id != user_id,
        # An inviter who has since joined another household no longer owns one to join.
        Invite.user_id.not_in(select(HouseholdMember.user_id)),
    )
    if household_only:
        stmt = stmt.where(Invite.role.is_not(None))
    claimed = db.execute(
        stmt.values(used_at=now, used_by_user_id=user_id).execution_options(
            synchronize_session=False
        )
    )
    if claimed.rowcount != 1:
        return None
    return db.scalar(select(Invite).where(Invite.code_hash == code_hash))


def join_household(db: Session, invite: Invite, user: User, request: Request | None) -> None:
    db.add(HouseholdMember(owner_id=invite.user_id, user_id=user.id, role=invite.role))
    audit.record(
        db, invite.user_id, user.id, "member_joined", user.email, request, role=invite.role
    )


def _issue_token(
    db: Session, user_id: uuid.UUID, purpose: str, new_email: str | None = None
) -> str:
    reset = purpose == "reset_password"
    token = new_secret(RESET_PREFIX if reset else VERIFY_PREFIX)
    db.add(
        UserToken(
            user_id=user_id,
            purpose=purpose,
            token_hash=hash_secret(token),
            new_email=new_email,
            expires_at=datetime.now(UTC) + (RESET_TTL if reset else VERIFY_TTL),
        )
    )
    return token


def _claim_token(db: Session, token: str, purposes: tuple[str, ...]) -> UserToken | None:
    now = datetime.now(UTC)
    token_hash = hash_secret(token.strip())
    claimed = db.execute(
        update(UserToken)
        .where(
            UserToken.token_hash == token_hash,
            UserToken.purpose.in_(purposes),
            UserToken.used_at.is_(None),
            UserToken.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        db.rollback()
        return None
    return db.scalar(select(UserToken).where(UserToken.token_hash == token_hash))


def _mail_verify(bg: BackgroundTasks, to: str, token: str) -> None:
    link = f"{get_settings().public_base}/#/verify-email?token={token}"
    bg.add_task(
        mailer.send_email,
        to,
        "Confirm your email for CyberTron",
        f"Hello,\n\nPlease confirm this email address for your CyberTron account:\n\n{link}\n\n"
        "The link works for 48 hours. If you did not ask for this, you can ignore this email.\n",
    )


def second_factor_ok(db: Session, user: User, code: str) -> bool:
    """A TOTP code (each time step accepted once) or an unused recovery code (consumed)."""
    step = totp.matching_step(user.totp_secret, code) if user.totp_secret else None
    if step is not None:
        res = db.execute(
            update(User)
            .where(
                User.id == user.id,
                or_(User.totp_last_step.is_(None), User.totp_last_step < step),
            )
            .values(totp_last_step=step)
            .execution_options(synchronize_session=False)
        )
        return res.rowcount == 1
    hashes = (user.totp_recovery or "").split()
    code_hash = hash_secret(totp.normalise_recovery(code))
    if code_hash not in hashes:
        return False
    remaining = " ".join(h for h in hashes if h != code_hash) or None
    # Compare-and-swap: two concurrent logins cannot both spend the same recovery code.
    res = db.execute(
        update(User)
        .where(User.id == user.id, User.totp_recovery == user.totp_recovery)
        .values(totp_recovery=remaining)
        .execution_options(synchronize_session=False)
    )
    return res.rowcount == 1


def _me_out(db: Session, user: User) -> MeOut:
    owner_id, role = household_of(db, user.id)
    plan = (
        user.plan
        if owner_id == user.id
        else db.scalar(select(User.plan).where(User.id == owner_id))
    )
    return MeOut(
        id=user.id,
        email=user.email,
        created_at=user.created_at,
        display_name=user.display_name,
        email_verified=user.email_verified_at is not None,
        totp_enabled=user.totp_enabled,
        google_linked=user.google_sub is not None,
        is_admin=user.is_admin,
        plan=plan or "free",
        role=role,
        household_owner_id=owner_id,
    )


@router.get("/registration", response_model=RegistrationOut)
def registration(db: Session = Depends(get_db)) -> RegistrationOut:
    return RegistrationOut(open=_registration_open(db))


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(
    body: RegisterRequest,
    request: Request,
    bg: BackgroundTasks,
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
    try:
        db.flush()  # assign user.id
        if body.invite_code:
            # Atomic single-use claim, in the same transaction as the new user: a failed
            # insert rolls the claim back so the invite stays usable. A household invite
            # (cth_) also joins its household (sign up + join in one step).
            invite = claim_invite(db, body.invite_code, user.id)
            if invite is None:
                db.rollback()
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN if not is_open else status.HTTP_400_BAD_REQUEST,
                    "invite_required" if not is_open else "invalid_code",
                )
            if invite.role is not None:
                join_household(db, invite, user, request)
        token = _issue_token(db, user.id, "verify_email")
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered") from None
    db.refresh(user)
    _mail_verify(bg, user.email, token)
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

    def fail(detail: str) -> HTTPException:
        ratelimit.record(rds, "login-fail", pair, window)
        ratelimit.record(rds, "login-fail-email", body.email, window)
        if user is not None:
            audit.record(db, household_of(db, user.id)[0], user.id, "login_failed", None, request)
            db.commit()
        return HTTPException(status.HTTP_401_UNAUTHORIZED, detail)

    if not ok or user is None:
        raise fail("Invalid email or password")
    if user.disabled_at is not None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account_disabled")
    if user.totp_enabled:
        if not body.totp:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "totp_required")
        if not second_factor_ok(db, user, body.totp):
            db.rollback()
            raise fail("totp_invalid")

    # Only this (email, IP) pair is cleared: a success must not wipe an attacker's tally
    # toward the per-email ceiling.
    ratelimit.reset(rds, "login-fail", pair, window)
    return TokenOut(access_token=complete_login(db, user, request, response))


def complete_login(
    db: Session, user: User, request: Request, response: Response, **meta: object
) -> str:
    """The last step of every sign-in (password or Google): admin grant, audit, cookie."""
    admins = {e.strip().lower() for e in get_settings().admin_emails.split(",") if e.strip()}
    # Only a verified address: with open sign-up anyone could register an ADMIN_EMAILS address.
    if user.email in admins and user.email_verified_at is not None:
        user.is_admin = True
    audit.record(db, household_of(db, user.id)[0], user.id, "login", None, request, **meta)
    db.commit()
    token = create_access_token(user.id, user.token_version)
    _set_session_cookie(response, token)
    return token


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
    request: Request,
    auth: tuple[User, TokenClaims] = Depends(get_current_claims),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    """Sign out everywhere: every token issued so far for this user stops working (CT2-03)."""
    user, claims = auth
    db.execute(update(User).where(User.id == user.id).values(token_version=User.token_version + 1))
    audit.record(db, household_of(db, user.id)[0], user.id, "logout_all", None, request)
    db.commit()
    sessions.revoke(rds, claims)  # belt and braces for this very token
    log.info("user %s signed out of all sessions", user.id)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_session_cookie(response)
    return response


@router.get("/me", response_model=MeOut)
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> MeOut:
    return _me_out(db, user)


@router.patch("/me", response_model=MeOut)
def patch_me(
    body: MePatch, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> MeOut:
    user.display_name = body.display_name
    db.commit()
    return _me_out(db, user)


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
    # Memberships go both ways: leaving another household, and (as owner) the household
    # itself, whose members return to their own households.
    db.execute(
        delete(HouseholdMember).where(
            or_(HouseholdMember.user_id == uid, HouseholdMember.owner_id == uid)
        )
    )
    db.execute(delete(AuditEvent).where(AuditEvent.owner_id == uid))
    db.execute(update(AuditEvent).where(AuditEvent.actor_id == uid).values(actor_id=None))
    db.execute(delete(UserToken).where(UserToken.user_id == uid))
    # Other households' logs keep the event (who invited, when) but not this person's address.
    db.execute(
        update(AuditEvent)
        .where(func.lower(AuditEvent.target) == user.email.lower())
        .values(target=None)
    )
    for agent_id in db.scalars(select(Agent.id).where(Agent.user_id == uid)).all():
        erase_agent(db, agent_id)
    db.execute(delete(Incident).where(Incident.user_id == uid))
    db.execute(delete(EntityFeedback).where(EntityFeedback.user_id == uid))
    db.execute(delete(Rule).where(Rule.user_id == uid))
    db.execute(delete(NotificationPrefs).where(NotificationPrefs.user_id == uid))
    db.execute(delete(Webhook).where(Webhook.owner_id == uid))
    db.execute(delete(EnrollmentToken).where(EnrollmentToken.user_id == uid))
    db.execute(delete(Invite).where(Invite.user_id == uid))
    db.execute(update(Invite).where(Invite.used_by_user_id == uid).values(used_by_user_id=None))
    db.execute(delete(User).where(User.id == uid))
    db.commit()
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_session_cookie(response)
    return response


@router.post("/invites", response_model=InviteCreated, status_code=status.HTTP_201_CREATED)
def create_invite(
    tenant: Tenant = Depends(require_writer), db: Session = Depends(get_db)
) -> InviteCreated:
    settings = get_settings()
    code = INVITE_PREFIX + secrets.token_urlsafe(16)
    expires_at = datetime.now(UTC) + timedelta(days=settings.invite_ttl_days)
    db.add(Invite(user_id=tenant.owner_id, code_hash=hash_secret(code), expires_at=expires_at))
    db.commit()
    return InviteCreated(
        code=code,
        expires_at=expires_at,
        invite_url=f"{settings.public_base}/#/register?invite={code}",
    )


@router.get("/invites", response_model=list[InviteOut])
def list_invites(
    tenant: Tenant = Depends(require_writer), db: Session = Depends(get_db)
) -> list[Invite]:
    return list(
        db.scalars(
            select(Invite)
            .where(
                Invite.user_id == tenant.owner_id,
                Invite.role.is_(None),  # household invites: GET /household/invites
                Invite.used_at.is_(None),
                Invite.expires_at > datetime.now(UTC),
            )
            .order_by(Invite.created_at.desc())
        ).all()
    )


# ---------------------------------------------------------------- email verification
@router.post("/verify-email", status_code=status.HTTP_204_NO_CONTENT)
def verify_email(
    body: TokenRequest, request: Request, bg: BackgroundTasks, db: Session = Depends(get_db)
) -> Response:
    """Confirms a sign-up address, or (purpose change_email) switches to the new address."""
    tok = _claim_token(db, body.token, ("verify_email", "change_email"))
    if tok is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_token")
    user = db.get(User, tok.user_id)
    assert user is not None  # tokens cascade with their user
    now = datetime.now(UTC)
    if tok.purpose == "change_email":
        assert tok.new_email is not None
        if db.scalar(select(User.id).where(User.email == tok.new_email)) is not None:
            db.rollback()
            raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")
        old_email, user.email = user.email, tok.new_email
        user.email_verified_at = now
        audit.record(db, household_of(db, user.id)[0], user.id, "email_changed", None, request)
        bg.add_task(
            mailer.send_email,
            old_email,
            "Your CyberTron email address was changed",
            f"Hello,\n\nThe sign-in email of your CyberTron account is now {user.email}.\n"
            "If you did not do this, reset your password and contact your administrator.\n",
        )
    elif user.email_verified_at is None:
        user.email_verified_at = now
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered") from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/verify-email/resend", status_code=status.HTTP_202_ACCEPTED)
def resend_verification(
    bg: BackgroundTasks,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    ratelimit.hit(rds, "verify-resend", str(user.id), RESEND_PER_HOUR, 3600)
    if user.email_verified_at is None:
        token = _issue_token(db, user.id, "verify_email")
        db.commit()
        _mail_verify(bg, user.email, token)
    return Response(status_code=status.HTTP_202_ACCEPTED)


# ---------------------------------------------------------------- passwords
@router.post("/password-reset", status_code=status.HTTP_202_ACCEPTED)
def request_password_reset(
    body: EmailRequest,
    request: Request,
    bg: BackgroundTasks,
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    """Always 202, whether or not the address has an account (no enumeration)."""
    ratelimit.hit(rds, "pwreset-ip", ratelimit.client_ip(request), RESET_PER_HOUR, 3600)
    ratelimit.hit(rds, "pwreset-email", body.email, RESET_PER_HOUR, 3600)
    user = db.scalar(select(User).where(User.email == body.email))
    if user is not None and user.disabled_at is None:
        token = _issue_token(db, user.id, "reset_password")
        db.commit()
        link = f"{get_settings().public_base}/#/reset-password?token={token}"
        bg.add_task(
            mailer.send_email,
            user.email,
            "Reset your CyberTron password",
            f"Hello,\n\nSomeone asked to reset the password of your CyberTron account. "
            f"To choose a new one, open:\n\n{link}\n\nThe link works for 1 hour. "
            "If it was not you, ignore this email: your password stays the same.\n",
        )
    return Response(status_code=status.HTTP_202_ACCEPTED)


@router.post("/password-reset/confirm", status_code=status.HTTP_204_NO_CONTENT)
def confirm_password_reset(
    body: PasswordResetConfirm, request: Request, db: Session = Depends(get_db)
) -> Response:
    tok = _claim_token(db, body.token, ("reset_password",))
    if tok is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_token")
    user = db.get(User, tok.user_id)
    assert user is not None
    problem = password_problem(body.password, user.email)
    if problem is not None:
        db.rollback()  # the token stays usable
        raise HTTPException(422, problem)
    now = datetime.now(UTC)
    user.password_hash = hash_password(body.password)
    user.token_version += 1  # every existing session ends
    user.email_verified_at = user.email_verified_at or now  # the link proved the inbox
    db.execute(
        update(UserToken)
        .where(
            UserToken.user_id == user.id,
            UserToken.purpose == "reset_password",
            UserToken.used_at.is_(None),
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    audit.record(db, household_of(db, user.id)[0], user.id, "password_reset", None, request)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    body: PasswordChange,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "invalid_password")
    problem = password_problem(body.new_password, user.email)
    if problem is not None:
        raise HTTPException(422, problem)
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1  # signs out every other session ...
    audit.record(db, household_of(db, user.id)[0], user.id, "password_changed", None, request)
    db.commit()
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    # ... while this browser gets a fresh session.
    _set_session_cookie(response, create_access_token(user.id, user.token_version))
    return response


@router.post("/email", status_code=status.HTTP_202_ACCEPTED)
def change_email(
    body: EmailChange,
    bg: BackgroundTasks,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    ratelimit.hit(rds, "verify-resend", str(user.id), RESEND_PER_HOUR, 3600)
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "invalid_password")
    if db.scalar(select(User.id).where(User.email == body.new_email)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")
    token = _issue_token(db, user.id, "change_email", new_email=body.new_email)
    db.commit()
    _mail_verify(bg, body.new_email, token)
    return Response(status_code=status.HTTP_202_ACCEPTED)


# ---------------------------------------------------------------- 2FA (TOTP)
@router.post("/2fa/setup", response_model=TotpSetupOut)
def totp_setup(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "totp_already_enabled")
    user.totp_secret = totp.new_secret()
    user.totp_last_step = None
    db.commit()
    return TotpSetupOut(
        secret=user.totp_secret, otpauth_url=totp.otpauth_url(user.totp_secret, user.email)
    )


@router.post("/2fa/enable", response_model=RecoveryCodesOut)
def totp_enable(
    body: TotpCode,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if user.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "totp_already_enabled")
    # Else someone squatting an unverified sign-up could lock the real owner out after a reset.
    if user.email_verified_at is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "email_not_verified")
    if not user.totp_secret:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "totp_setup_required")
    if not second_factor_ok(db, user, body.code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "totp_invalid")
    codes = totp.new_recovery_codes()
    user.totp_enabled = True
    user.totp_recovery = " ".join(hash_secret(c) for c in codes)
    audit.record(db, household_of(db, user.id)[0], user.id, "2fa_enabled", None, request)
    db.commit()
    return RecoveryCodesOut(recovery_codes=codes)


@router.post("/2fa/disable", status_code=status.HTTP_204_NO_CONTENT)
def totp_disable(
    body: TotpDisable,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "invalid_password")
    if user.totp_enabled:
        if not second_factor_ok(db, user, body.code):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "totp_invalid")
        audit.record(db, household_of(db, user.id)[0], user.id, "2fa_disabled", None, request)
    user.totp_enabled = False
    user.totp_secret = user.totp_recovery = user.totp_last_step = None
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
