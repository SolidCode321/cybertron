"""Sign in with Google (OpenID Connect, authorization code + PKCE).

See docs/CONTRACT.md "Google sign-in". Off unless GOOGLE_CLIENT_ID is set.
"""

import base64
import hashlib
import json
import logging
import re
import secrets
import time
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime

import jwt
import redis
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth import _registration_open, complete_login, second_factor_ok
from app.api.deps import household_of
from app.core import audit, ratelimit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import hash_password
from app.ingest.stream import get_redis
from app.models import User
from app.schemas import EmailAddr, GoogleAppOut, GoogleAppRequest, GoogleTotpOut, GoogleTotpRequest

router = APIRouter(prefix="/auth", tags=["auth"])
log = logging.getLogger("cybertron.google")

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105 - a URL, not a secret
ISSUERS = {"https://accounts.google.com", "accounts.google.com"}
STATE_PREFIX = "gsso:state:"
PENDING_PREFIX = "gsso:pending:"
APP_PREFIX = "gsso:app:"
STATE_TTL = 600
PENDING_TTL = 300
APP_TTL = 120
START_PER_MINUTE = 20  # per client IP
# Same-app hash routes only (no scheme, no host, no spaces or control characters).
_NEXT_RE = re.compile(r"^#/(?!/)[A-Za-z0-9\-._~/?=&%]{0,500}$")
_email = TypeAdapter(EmailAddr)


class _Fail(Exception):
    def __init__(self, code: str = "google_failed") -> None:
        self.code = code


def _enabled() -> None:
    if not get_settings().google_client_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")


def _state_cookie() -> str:
    return "__Host-ct_oauth" if get_settings().cookie_secure else "ct_oauth"


def _redirect_uri() -> str:
    return f"{get_settings().public_base}/api/v1/auth/google/callback"


def _to_login(code: str) -> RedirectResponse:
    return RedirectResponse(f"{get_settings().public_base}/#/login?error={code}", 302)


def _s256(verifier: str) -> str:
    """PKCE S256 challenge (RFC 7636)."""
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _to_app(query: str) -> HTMLResponse:
    """Hand the result to the desktop app, which registered the cybertron: scheme."""
    link = f"cybertron://sso?{query}"  # only our own codes and URL-safe tokens
    return HTMLResponse(
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>CyberTron</title>'
        '<meta name="viewport" content="width=device-width">'
        f'<meta http-equiv="refresh" content="0;url={link}">'
        "<h1>Go back to the CyberTron app</h1>"
        f'<p><a href="{link}">Open CyberTron</a></p>'
        "<p>You can close this tab afterwards.</p></html>",
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


def _totp_pending(rds: redis.Redis, user: User, next_route: str) -> str:
    pending = secrets.token_urlsafe(32)
    entry = json.dumps({"user": str(user.id), "next": next_route})
    rds.set(PENDING_PREFIX + pending, entry, ex=PENDING_TTL)
    return pending


def _post_token(fields: dict[str, str]) -> dict:
    """POST to Google's token endpoint (fixed https URL, verified TLS, 10 s timeout)."""
    req = urllib.request.Request(  # noqa: S310 - constant https URL
        TOKEN_URL,
        data=urllib.parse.urlencode(fields).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as res:  # noqa: S310
        return json.load(res)


def _id_claims(id_token: str, nonce: str) -> dict:
    # No signature check: the id_token came straight from Google's token endpoint over
    # verified TLS, which OIDC Core 3.1.3.7 (item 6) allows in place of validating the signature.
    claims = jwt.decode(id_token, options={"verify_signature": False})
    exp = claims.get("exp")
    ok = (
        claims.get("iss") in ISSUERS
        and claims.get("aud") == get_settings().google_client_id
        and isinstance(exp, int | float)
        and not isinstance(exp, bool)
        and exp > time.time()
        and isinstance(claims.get("nonce"), str)
        and secrets.compare_digest(claims["nonce"], nonce)
        and claims.get("email_verified") in (True, "true")
        and isinstance(claims.get("sub"), str)
        and 0 < len(claims["sub"]) <= 255
        and isinstance(claims.get("email"), str)
    )
    if not ok:
        raise _Fail()
    return claims


@router.get("/providers")
def providers() -> dict:
    return {"google": bool(get_settings().google_client_id)}


@router.get("/google/start")
def google_start(
    request: Request,
    next: str = "",
    app: str | None = Query(None, pattern=r"^[A-Za-z0-9_-]{43}$"),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    """``app``: the desktop app's S256 challenge. Google refuses embedded windows, so the app runs
    this in the normal browser and gets a one-time code back that only its verifier can redeem."""
    _enabled()
    ratelimit.hit(rds, "google-start", ratelimit.client_ip(request), START_PER_MINUTE, 60)
    settings = get_settings()
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)  # 64 chars (RFC 7636: 43-128)
    entry = {
        "nonce": nonce,
        "verifier": verifier,
        "next": next if _NEXT_RE.match(next) else "",
        "app": app,
    }
    try:
        rds.set(STATE_PREFIX + state, json.dumps(entry), ex=STATE_TTL)
    except redis.RedisError as exc:
        log.warning("google sign-in unavailable (redis): %s", exc)
        return _to_login("google_failed")
    query = urllib.parse.urlencode(
        {
            "client_id": settings.google_client_id,
            "response_type": "code",
            "scope": "openid email profile",
            "redirect_uri": _redirect_uri(),
            "state": state,
            "nonce": nonce,
            "code_challenge": _s256(verifier),
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
    )
    response = RedirectResponse(f"{AUTH_URL}?{query}", 302)
    # Lax, not Strict: the callback is a top-level navigation coming from accounts.google.com.
    response.set_cookie(
        _state_cookie(),
        state,
        max_age=STATE_TTL,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )
    return response


def _find_or_create(db: Session, sub: str, email: str) -> User:
    user = db.scalar(select(User).where(User.google_sub == sub))
    if user is not None:
        return user
    now = datetime.now(UTC)
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        if not _registration_open(db):
            raise _Fail("registration_closed")
        # Random password nobody knows: password sign-in works only after "forgot password".
        user = User(
            email=email,
            password_hash=hash_password(secrets.token_urlsafe(32)),
            email_verified_at=now,
            google_sub=sub,
        )
        db.add(user)
        db.flush()
        return user
    if user.google_sub is not None:
        raise _Fail()  # this address is already linked to another Google account
    if user.email_verified_at is None:
        # Nobody proved this inbox before Google did: whoever signed up with it may not own it,
        # so their password and sessions stop working (pre-account-takeover).
        user.password_hash = hash_password(secrets.token_urlsafe(32))
        user.token_version += 1
        user.email_verified_at = now
    user.google_sub = sub
    return user


@router.get("/google/callback")
def google_callback(
    request: Request,
    code: str = "",
    state: str = "",
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> Response:
    _enabled()
    settings = get_settings()
    response: Response
    app = None
    try:
        cookie = request.cookies.get(_state_cookie(), "")
        if not (state and code and secrets.compare_digest(cookie.encode(), state.encode())):
            raise _Fail()
        raw = rds.getdel(STATE_PREFIX + state)  # single use
        if raw is None:
            raise _Fail()
        entry = json.loads(raw)
        app = entry.get("app")
        tokens = _post_token(
            {
                "code": code,
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "redirect_uri": _redirect_uri(),
                "grant_type": "authorization_code",
                "code_verifier": entry["verifier"],
            }
        )
        claims = _id_claims(str(tokens.get("id_token", "")), entry["nonce"])
        try:
            email = _email.validate_python(claims["email"])
        except ValidationError:
            raise _Fail() from None
        user = _find_or_create(db, claims["sub"], email)
        if user.disabled_at is not None:
            raise _Fail("account_disabled")
        next_route = entry["next"] or "#/home"
        if app:  # sign the app in, not this browser
            db.commit()
            app_code = secrets.token_urlsafe(32)
            grant = {"user": str(user.id), "next": next_route, "challenge": app}
            rds.set(APP_PREFIX + app_code, json.dumps(grant), ex=APP_TTL)
            response = _to_app(f"code={app_code}")
        elif user.totp_enabled:
            db.commit()  # keep the link; the second factor completes the sign-in
            pending = _totp_pending(rds, user, next_route)
            response = RedirectResponse(
                f"{settings.public_base}/#/login?sso=totp&pending={pending}", 302
            )
        else:
            response = RedirectResponse(f"{settings.public_base}/{next_route}", 302)
            complete_login(db, user, request, response, method="google")
    except _Fail as fail:
        db.rollback()
        response = _to_app(f"error={fail.code}") if app else _to_login(fail.code)
    except Exception:  # network, TLS, provider error, malformed token, Redis, database
        db.rollback()
        log.warning("google sign-in failed", exc_info=True)
        response = _to_app("error=google_failed") if app else _to_login("google_failed")
    response.delete_cookie(
        _state_cookie(), path="/", secure=settings.cookie_secure, httponly=True, samesite="lax"
    )
    return response


@router.post("/google/app", response_model=GoogleAppOut)
def google_app(
    body: GoogleAppRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> GoogleAppOut:
    """The desktop app trades its one-time code for a session (or the two-step sign-in step)."""
    _enabled()
    ratelimit.hit(rds, "google-app", ratelimit.client_ip(request), START_PER_MINUTE, 60)
    try:
        raw = rds.getdel(APP_PREFIX + body.code)  # single use, also after a wrong verifier
    except redis.RedisError:
        raw = None
    grant = json.loads(raw) if raw else None
    if grant is None or not secrets.compare_digest(_s256(body.verifier), grant["challenge"]):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_token")
    user = db.get(User, uuid.UUID(grant["user"]))
    if user is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_token")
    if user.disabled_at is not None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account_disabled")
    if user.totp_enabled:
        return GoogleAppOut(pending=_totp_pending(rds, user, grant["next"]), next=grant["next"])
    complete_login(db, user, request, response, method="google")
    return GoogleAppOut(next=grant["next"])


@router.post("/google/totp", response_model=GoogleTotpOut)
def google_totp(
    body: GoogleTotpRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    rds: redis.Redis = Depends(get_redis),
) -> GoogleTotpOut:
    """Second step of a Google sign-in for accounts with two-step sign-in (same limits as login)."""
    _enabled()
    settings = get_settings()
    window = settings.rate_limit_login_failure_window_s
    ip = ratelimit.client_ip(request)
    ratelimit.hit(rds, "login-ip", ip, settings.rate_limit_login_per_minute, 60)
    key = PENDING_PREFIX + body.pending
    try:
        raw = rds.get(key)
    except redis.RedisError:
        raw = None
    user = db.get(User, uuid.UUID(json.loads(raw)["user"])) if raw else None
    if user is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_token")
    pair = f"{user.email}|{ip}"
    ratelimit.check(rds, "login-fail", pair, settings.rate_limit_login_failures, window)
    ratelimit.check(
        rds, "login-fail-email", user.email, settings.rate_limit_login_failures_per_email, window
    )
    if user.disabled_at is not None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account_disabled")
    if user.totp_enabled and not second_factor_ok(db, user, body.totp):
        db.rollback()
        ratelimit.record(rds, "login-fail", pair, window)
        ratelimit.record(rds, "login-fail-email", user.email, window)
        audit.record(db, household_of(db, user.id)[0], user.id, "login_failed", None, request)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "totp_invalid")
    if not rds.delete(key):  # a parallel request already used it
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_token")
    ratelimit.reset(rds, "login-fail", pair, window)
    token = complete_login(db, user, request, response, method="google")
    return GoogleTotpOut(access_token=token, next=json.loads(raw)["next"])
