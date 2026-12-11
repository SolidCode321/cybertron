"""Password hashing (Argon2), user JWTs and opaque secret generation/hashing."""

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import get_settings

ENROLL_PREFIX = "cte_"
AGENT_KEY_PREFIX = "ctk_"
JWT_ALGORITHM = "HS256"

_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


@dataclass(frozen=True)
class TokenClaims:
    """The parts of a verified user JWT the API acts on (CT2-03)."""

    user_id: uuid.UUID
    jti: str  # unique per token: the key of a single-session revocation
    token_version: int  # must equal users.token_version: bumped by "sign out everywhere"
    exp: int  # epoch seconds


def create_access_token(user_id: uuid.UUID, token_version: int = 0) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "typ": "user",
        "jti": secrets.token_urlsafe(16),
        "tv": token_version,
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_expire_minutes),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> TokenClaims | None:
    """Return the claims of a valid (signed, unexpired) user JWT, else None.

    Revocation (denylisted jti, stale token_version) is checked by the caller, which has the
    database and Redis at hand (app.api.deps.get_current_user).
    """
    try:
        payload = jwt.decode(
            token,
            get_settings().secret_key,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "exp", "jti", "tv"]},
        )
    except jwt.PyJWTError:
        return None
    if payload.get("typ") != "user":
        return None
    jti, tv, exp = payload["jti"], payload["tv"], payload["exp"]
    if not isinstance(jti, str) or not 8 <= len(jti) <= 64:
        return None
    if isinstance(tv, bool) or not isinstance(tv, int) or isinstance(exp, bool):
        return None
    try:
        return TokenClaims(
            user_id=uuid.UUID(payload["sub"]), jti=jti, token_version=tv, exp=int(exp)
        )
    except (ValueError, TypeError):
        return None


def new_secret(prefix: str) -> str:
    """Opaque bearer secret, e.g. ``cte_<urlsafe32>`` or ``ctk_<urlsafe32>``."""
    return prefix + secrets.token_urlsafe(32)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()
