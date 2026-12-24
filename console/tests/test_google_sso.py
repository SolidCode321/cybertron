"""Sign in with Google (docs/CONTRACT.md "Google sign-in"); Google's token endpoint is mocked."""

import re
import time
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from sqlalchemy import select, update

from app.api import google
from app.core import totp
from app.models import AuditEvent, User
from tests.conftest import TEST_PASSWORD, register_and_login

CLIENT_ID = "cid.apps.googleusercontent.com"
COOKIE = "__Host-ct_oauth"  # PUBLIC_URL is https in tests
BASE = "https://console.test"


@pytest.fixture
def g(settings, monkeypatch):
    """Feature on; the mocked token endpoint returns an id_token carrying g['claims']."""
    monkeypatch.setattr(settings, "google_client_id", CLIENT_ID)
    monkeypatch.setattr(settings, "google_client_secret", "shh")
    state = {"claims": {}, "calls": []}

    def fake_post(fields):
        state["calls"].append(fields)
        token = jwt.encode(state["claims"], "x" * 32, algorithm="HS256")  # signature unchecked
        return {"access_token": "x", "id_token": token}

    monkeypatch.setattr(google, "_post_token", fake_post)
    return state


def start(client, next_route=None):
    params = {"next": next_route} if next_route is not None else {}
    r = client.get("/api/v1/auth/google/start", params=params, follow_redirects=False)
    assert r.status_code == 302, r.text
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert r.headers["location"].startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    assert q["response_type"] == ["code"] and q["scope"] == ["openid email profile"]
    assert q["code_challenge_method"] == ["S256"] and q["prompt"] == ["select_account"]
    assert q["redirect_uri"] == [f"{BASE}/api/v1/auth/google/callback"]
    cookie = r.headers["set-cookie"]
    assert f"{COOKIE}=" in cookie and "samesite=lax" in cookie.lower()
    return q["state"][0], q["nonce"][0]


def callback(client, g, state, nonce, /, cookie=None, **claims):
    g["claims"] = {
        "iss": "https://accounts.google.com",
        "aud": CLIENT_ID,
        "exp": int(time.time()) + 300,
        "nonce": nonce,
        "sub": "g-123",
        "email": "Gina@Example.com",
        "email_verified": True,
    } | claims
    return client.get(
        "/api/v1/auth/google/callback",
        params={"code": "authcode", "state": state},
        headers={"Cookie": f"{COOKIE}={state if cookie is None else cookie}"},
        follow_redirects=False,
    )


def signed_in(r) -> bool:
    return "__Host-ct_session=" in r.headers.get("set-cookie", "")


def sign_in(client, g, next_route=None, **claims):
    state, nonce = start(client, next_route)
    return callback(client, g, state, nonce, **claims)


def test_new_user_happy_path(client, db, g):
    r = sign_in(client, g)
    assert r.status_code == 302 and r.headers["location"] == f"{BASE}/#/home"
    assert signed_in(r)
    call = g["calls"][0]
    assert call["client_secret"] == "shh" and call["code_verifier"] and call["code"] == "authcode"
    user = db.scalar(select(User).where(User.email == "gina@example.com"))
    assert user.google_sub == "g-123" and user.email_verified_at is not None
    assert user.plan == "free"
    ev = db.scalar(select(AuditEvent).where(AuditEvent.action == "login"))
    assert ev.meta == {"method": "google"}
    # Password sign-in does not work until "forgot password".
    body = {"email": "gina@example.com", "password": "anything-at-all-1"}
    r = client.post("/api/v1/auth/login", json=body)
    assert r.status_code == 401
    # Same Google account again: same user, and /auth/me says linked.
    r = sign_in(client, g)
    assert signed_in(r)
    token = r.headers["set-cookie"].split("__Host-ct_session=")[1].split(";")[0]
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).json()
    assert me["google_linked"] is True and me["email"] == "gina@example.com"


def test_links_existing_account_by_email(client, db, g):
    register_and_login(client, "gina@example.com")
    r = sign_in(client, g)
    assert signed_in(r)
    user = db.scalar(select(User).where(User.email == "gina@example.com"))
    assert user.google_sub == "g-123" and user.email_verified_at is not None
    assert user.token_version == 1  # unverified before: the squatter's password/sessions end
    r = client.post(
        "/api/v1/auth/login", json={"email": "gina@example.com", "password": TEST_PASSWORD}
    )
    assert r.status_code == 401


def test_link_keeps_password_of_verified_account(client, db, g):
    register_and_login(client, "gina@example.com")
    db.execute(update(User).values(email_verified_at=datetime.now(UTC)))
    db.commit()
    assert signed_in(sign_in(client, g))
    r = client.post(
        "/api/v1/auth/login", json={"email": "gina@example.com", "password": TEST_PASSWORD}
    )
    assert r.status_code == 200


def test_registration_closed(client, settings, monkeypatch, g):
    register_and_login(client, "first@example.com")
    monkeypatch.setattr(settings, "allow_registration", False)
    r = sign_in(client, g)
    assert r.headers["location"] == f"{BASE}/#/login?error=registration_closed"
    assert not signed_in(r)


@pytest.mark.parametrize(
    "claims",
    [
        {"email_verified": False},
        {"aud": "someone-else"},
        {"iss": "https://evil.example"},
        {"nonce": "wrong"},
        {"exp": int(time.time()) - 10},
    ],
)
def test_bad_id_token_rejected(client, db, g, claims):
    r = sign_in(client, g, **claims)
    assert r.headers["location"] == f"{BASE}/#/login?error=google_failed"
    assert not signed_in(r)
    assert db.scalar(select(User.id)) is None


def test_state_mismatch_and_replay(client, g):
    state, nonce = start(client)
    r = callback(client, g, state, nonce, cookie="other")
    assert r.headers["location"].endswith("error=google_failed") and not g["calls"]
    r = callback(client, g, state, nonce)  # the mismatch did not consume it
    assert signed_in(r)
    r = callback(client, g, state, nonce)  # single use
    assert r.headers["location"].endswith("error=google_failed") and not signed_in(r)
    assert len(g["calls"]) == 1


@pytest.mark.parametrize(
    "next_route", ["https://evil.example", "//evil.example", "#//evil", "/#/home", "#/a b"]
)
def test_open_redirect_next_ignored(client, g, next_route):
    r = sign_in(client, g, next_route)
    assert r.headers["location"] == f"{BASE}/#/home"


def test_next_hash_route_kept(client, g):
    r = sign_in(client, g, "#/join?code=cth_abc-DEF_1")
    assert r.headers["location"] == f"{BASE}/#/join?code=cth_abc-DEF_1"


def enable_totp(client, db, email):
    headers = register_and_login(client, email)
    db.execute(update(User).values(email_verified_at=datetime.now(UTC)))
    db.commit()
    secret = client.post("/api/v1/auth/2fa/setup", headers=headers).json()["secret"]
    code = totp.code_at(secret, int(time.time() // 30))
    r = client.post("/api/v1/auth/2fa/enable", json={"code": code}, headers=headers)
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


def test_totp_pending_flow(client, db, g):
    secret, recovery = enable_totp(client, db, "gina@example.com")
    r = sign_in(client, g, "#/settings/security")
    assert not signed_in(r)
    loc = r.headers["location"]
    assert loc.startswith(f"{BASE}/#/login?sso=totp&pending=")
    pending = loc.split("pending=")[1]
    url = "/api/v1/auth/google/totp"
    r = client.post(url, json={"pending": pending, "totp": "000000"})
    assert r.status_code == 401 and r.json()["detail"] == "totp_invalid"
    r = client.post(url, json={"pending": pending, "totp": recovery[0]})
    assert r.status_code == 200 and signed_in(r)
    assert r.json()["next"] == "#/settings/security" and r.json()["access_token"]
    r = client.post(url, json={"pending": pending, "totp": recovery[1]})
    assert r.status_code == 400 and r.json()["detail"] == "invalid_token"  # single use


def test_totp_failures_rate_limited(client, db, g, settings):
    enable_totp(client, db, "gina@example.com")
    pending = sign_in(client, g).headers["location"].split("pending=")[1]
    for _ in range(settings.rate_limit_login_failures):
        r = client.post("/api/v1/auth/google/totp", json={"pending": pending, "totp": "000000"})
        assert r.status_code == 401
    r = client.post("/api/v1/auth/google/totp", json={"pending": pending, "totp": "000000"})
    assert r.status_code == 429


def test_disabled_account(client, db, g):
    sign_in(client, g)
    db.execute(update(User).values(disabled_at=datetime.now(UTC)))
    db.commit()
    r = sign_in(client, g)
    assert r.headers["location"] == f"{BASE}/#/login?error=account_disabled"
    assert not signed_in(r)


def test_admin_emails_applied(client, db, g, settings, monkeypatch):
    monkeypatch.setattr(settings, "admin_emails", "gina@example.com")
    sign_in(client, g)
    assert db.scalar(select(User.is_admin)) is True


def test_feature_off(client):
    assert client.get("/api/v1/auth/providers").json() == {"google": False}
    for path in ("/api/v1/auth/google/start", "/api/v1/auth/google/callback"):
        assert client.get(path, follow_redirects=False).status_code == 404
    r = client.post("/api/v1/auth/google/totp", json={"pending": "x", "totp": "1"})
    assert r.status_code == 404


def test_providers_on(client, g):
    assert client.get("/api/v1/auth/providers").json() == {"google": True}


# ---------------------------------------------------------------- desktop app
VERIFIER = "v" * 43


def app_browser_half(client, g, **claims):
    """What the normal browser does; returns the page that hands over to the app."""
    params = {"app": google._s256(VERIFIER), "next": "#/devices"}
    r = client.get("/api/v1/auth/google/start", params=params, follow_redirects=False)
    q = parse_qs(urlparse(r.headers["location"]).query)
    r = callback(client, g, q["state"][0], q["nonce"][0], **claims)
    assert r.status_code == 200 and not signed_in(r)  # the browser itself is not signed in
    return re.search(r'href="cybertron://sso\?(code|error)=([\w-]+)"', r.text).groups()


def redeem(client, code, verifier=VERIFIER):
    return client.post("/api/v1/auth/google/app", json={"code": code, "verifier": verifier})


def test_app_sign_in(client, g):
    kind, code = app_browser_half(client, g)
    r = redeem(client, code)
    assert kind == "code" and r.status_code == 200 and signed_in(r)
    assert r.json() == {"next": "#/devices", "pending": None}
    client.cookies.clear()
    assert redeem(client, code).status_code == 400  # single use


def test_app_code_needs_its_own_verifier(client, g):
    _, code = app_browser_half(client, g)
    r = redeem(client, code, "w" * 43)
    assert r.status_code == 400 and not signed_in(r)
    assert redeem(client, code).status_code == 400  # a wrong guess burns the code


def test_app_failure_goes_back_to_the_app(client, g):
    assert app_browser_half(client, g, nonce="wrong") == ("error", "google_failed")
    r = client.get("/api/v1/auth/google/start", params={"app": '"><script>'})
    assert r.status_code == 422


def test_app_two_step_sign_in(client, db, g):
    _, recovery = enable_totp(client, db, "gina@example.com")
    client.cookies.clear()
    _, code = app_browser_half(client, g)
    r = redeem(client, code)
    assert r.status_code == 200 and not signed_in(r)
    body = {"pending": r.json()["pending"], "totp": recovery[0]}
    r = client.post("/api/v1/auth/google/totp", json=body)
    assert r.status_code == 200 and signed_in(r) and r.json()["next"] == "#/devices"


def test_app_disabled_account(client, db, g):
    _, code = app_browser_half(client, g)
    db.execute(update(User).values(disabled_at=datetime.now(UTC)))
    db.commit()
    assert redeem(client, code).status_code == 403
