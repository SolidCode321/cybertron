"""Phase 2 accounts: email verification, password reset/change, email change, profile, TOTP,
disabled accounts, ADMIN_EMAILS (docs/CONTRACT.md "Accounts")."""

import re
import time
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, update

from app.core import totp
from app.models import User
from tests.conftest import TEST_PASSWORD, enroll_agent, mailed_secret, make_flow, register_and_login

API = "/api/v1"
NEW_PASSWORD = "Correct-horse-battery-77"  # noqa: S105


def login(client, email, password=TEST_PASSWORD, **extra):
    return client.post(f"{API}/auth/login", json={"email": email, "password": password, **extra})


def bearer(resp) -> dict:
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def me(client, headers) -> dict:
    return client.get(f"{API}/auth/me", headers=headers).json()


def test_totp_rfc6238_vector():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32("12345678901234567890")
    assert totp.code_at(secret, 59 // 30) == "287082"
    assert totp.code_at(secret, 1111111109 // 30) == "081804"
    assert totp.matching_step(secret, "287082", now=59 + 30) == 1  # previous step accepted
    assert totp.matching_step(secret, "287082", now=59 + 90) is None


def test_verify_email_flow(client, outbox):
    headers = register_and_login(client, "v@example.com")
    assert me(client, headers)["email_verified"] is False
    token = mailed_secret(outbox, "v@example.com", "token")
    assert token.startswith("ctv_")
    assert client.post(f"{API}/auth/verify-email", json={"token": token}).status_code == 204
    assert me(client, headers)["email_verified"] is True
    r = client.post(f"{API}/auth/verify-email", json={"token": token})
    assert r.status_code == 400 and r.json()["detail"] == "invalid_token"


def test_resend_rate_limited(client, outbox):
    headers = register_and_login(client, "r@example.com")
    for _ in range(3):
        assert client.post(f"{API}/auth/verify-email/resend", headers=headers).status_code == 202
    assert client.post(f"{API}/auth/verify-email/resend", headers=headers).status_code == 429
    assert len([m for m in outbox if m["To"] == "r@example.com"]) == 4  # sign-up + 3


def test_password_reset(client, outbox):
    old = register_and_login(client, "p@example.com")
    assert (
        client.post(f"{API}/auth/password-reset", json={"email": "nobody@example.com"}).status_code
        == 202
    )
    assert not [m for m in outbox if m["To"] == "nobody@example.com"]
    assert (
        client.post(f"{API}/auth/password-reset", json={"email": "P@example.com"}).status_code
        == 202
    )
    token = mailed_secret(outbox, "p@example.com", "token")
    assert token.startswith("ctr_")
    url = f"{API}/auth/password-reset/confirm"
    r = client.post(url, json={"token": token, "password": "short"})
    assert r.status_code == 422  # policy; the token stays usable
    assert client.post(url, json={"token": token, "password": NEW_PASSWORD}).status_code == 204
    assert client.get(f"{API}/auth/me", headers=old).status_code == 401  # sessions ended
    assert login(client, "p@example.com").status_code == 401
    assert login(client, "p@example.com", NEW_PASSWORD).status_code == 200
    assert client.post(url, json={"token": token, "password": NEW_PASSWORD}).status_code == 400


def test_password_reset_rate_limited(client):
    for _ in range(5):
        client.post(f"{API}/auth/password-reset", json={"email": "x@example.com"})
    r = client.post(f"{API}/auth/password-reset", json={"email": "x@example.com"})
    assert r.status_code == 429


def test_change_password_keeps_this_browser(client):
    headers = register_and_login(client, "c@example.com")
    url = f"{API}/auth/password"
    r = client.post(
        url, json={"current_password": "wrong", "new_password": NEW_PASSWORD}, headers=headers
    )
    assert r.status_code == 403
    r = client.post(
        url, json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD}, headers=headers
    )
    assert r.status_code == 204
    cookie = re.search(r"__Host-ct_session=([^;]+)", r.headers["set-cookie"]).group(1)
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 401
    r = client.get(f"{API}/auth/me", headers={"Cookie": f"__Host-ct_session={cookie}"})
    assert r.status_code == 200


def test_change_email(client, outbox):
    headers = register_and_login(client, "old@example.com")
    register_and_login(client, "taken@example.com")
    url = f"{API}/auth/email"
    body = {"new_email": "taken@example.com", "current_password": TEST_PASSWORD}
    assert client.post(url, json=body, headers=headers).status_code == 409
    body = {"new_email": "new@example.com", "current_password": "nope"}
    assert client.post(url, json=body, headers=headers).status_code == 403
    body["current_password"] = TEST_PASSWORD
    assert client.post(url, json=body, headers=headers).status_code == 202
    token = mailed_secret(outbox, "new@example.com", "token")
    assert client.post(f"{API}/auth/verify-email", json={"token": token}).status_code == 204
    assert me(client, headers)["email"] == "new@example.com"
    assert any(m["To"] == "old@example.com" and "changed" in m["Subject"] for m in outbox)
    assert login(client, "new@example.com").status_code == 200


def test_profile_display_name(client):
    headers = register_and_login(client, "n@example.com")
    r = client.patch(f"{API}/auth/me", json={"display_name": "  Ana  "}, headers=headers)
    assert r.status_code == 200 and r.json()["display_name"] == "Ana"
    r = client.patch(f"{API}/auth/me", json={"display_name": "evil‮exe"}, headers=headers)
    assert r.status_code == 422
    assert (
        client.patch(f"{API}/auth/me", json={"display_name": "x" * 81}, headers=headers).status_code
        == 422
    )
    r = client.patch(f"{API}/auth/me", json={"display_name": " "}, headers=headers)
    assert r.json()["display_name"] is None
    assert set(me(client, headers)) == {
        "id", "email", "display_name", "created_at", "email_verified", "totp_enabled",
        "google_linked", "is_admin", "plan", "role", "household_owner_id",
    }  # fmt: skip


def _verify(db, email):
    db.execute(update(User).where(User.email == email).values(email_verified_at=datetime.now(UTC)))
    db.commit()


def test_totp_needs_verified_email(client):
    headers = register_and_login(client, "u@example.com")
    client.post(f"{API}/auth/2fa/setup", headers=headers)
    r = client.post(f"{API}/auth/2fa/enable", json={"code": "000000"}, headers=headers)
    assert r.status_code == 403 and r.json()["detail"] == "email_not_verified"


def test_totp_lifecycle(client, db):
    headers = register_and_login(client, "t@example.com")
    _verify(db, "t@example.com")
    secret = client.post(f"{API}/auth/2fa/setup", headers=headers).json()["secret"]
    step = int(time.time() // 30)
    r = client.post(f"{API}/auth/2fa/enable", json={"code": "000000"}, headers=headers)
    if totp.code_at(secret, step) != "000000":
        assert r.status_code == 400 and r.json()["detail"] == "totp_invalid"
    r = client.post(
        f"{API}/auth/2fa/enable", json={"code": totp.code_at(secret, step - 1)}, headers=headers
    )
    assert r.status_code == 200
    codes = r.json()["recovery_codes"]
    assert len(codes) == 10 and all(re.fullmatch(r"[a-z0-9]{4}-[a-z0-9]{4}", c) for c in codes)
    assert me(client, headers)["totp_enabled"] is True

    r = login(client, "t@example.com")
    assert r.status_code == 401 and r.json()["detail"] == "totp_required"
    r = login(client, "t@example.com", totp="123")
    assert r.status_code == 401 and r.json()["detail"] == "totp_invalid"
    code = totp.code_at(secret, step + 1)
    assert login(client, "t@example.com", totp=code).status_code == 200
    r = login(client, "t@example.com", totp=code)  # replay of the same step
    assert r.status_code == 401 and r.json()["detail"] == "totp_invalid"
    assert login(client, "t@example.com", totp=codes[0].upper()).status_code == 200
    assert login(client, "t@example.com", totp=codes[0]).status_code == 401  # single use

    url = f"{API}/auth/2fa/disable"
    assert (
        client.post(url, json={"password": "x", "code": codes[1]}, headers=headers).status_code
        == 403
    )
    r = client.post(url, json={"password": TEST_PASSWORD, "code": codes[1]}, headers=headers)
    assert r.status_code == 204
    assert login(client, "t@example.com").status_code == 200


def test_totp_failures_count_as_failed_logins(client, db, settings, monkeypatch):
    monkeypatch.setattr(settings, "rate_limit_login_failures", 2)
    headers = register_and_login(client, "f@example.com")
    _verify(db, "f@example.com")
    secret = client.post(f"{API}/auth/2fa/setup", headers=headers).json()["secret"]
    client.post(
        f"{API}/auth/2fa/enable",
        json={"code": totp.code_at(secret, int(time.time() // 30))},
        headers=headers,
    )
    for _ in range(2):
        assert login(client, "f@example.com", totp="zzzz-zzzz").status_code == 401
    assert login(client, "f@example.com", totp="zzzz-zzzz").status_code == 429


def test_disabled_account(client, db, user_headers, agent_creds):
    db.execute(update(User).values(disabled_at=datetime.now(UTC)))
    db.commit()
    assert client.get(f"{API}/auth/me", headers=user_headers).status_code == 401
    r = login(client, "alice@example.com")
    assert r.status_code == 403 and r.json()["detail"] == "account_disabled"
    r = client.post(
        f"{API}/ingest/batch",
        json={"flows": [make_flow()]},
        headers={"Authorization": f"Bearer {agent_creds['api_key']}"},
    )
    assert r.status_code == 403


@pytest.mark.parametrize("listed", [True, False])
def test_admin_emails_applied_at_login(client, db, settings, monkeypatch, listed):
    monkeypatch.setattr(settings, "admin_emails", " Boss@example.com , other@x" if listed else "")
    register_and_login(client, "boss@example.com")
    # Unverified: someone may have signed up with the operator's address first.
    assert me(client, bearer(login(client, "boss@example.com")))["is_admin"] is False
    _verify(db, "boss@example.com")
    assert me(client, bearer(login(client, "boss@example.com")))["is_admin"] is listed


def test_unverified_account_works_normally(client, user_headers):
    # Only notification emails need a verified address.
    enroll_agent(client, user_headers)
    assert len(client.get(f"{API}/agents", headers=user_headers).json()) == 1
    assert me(client, user_headers)["plan"] == "free"


def test_user_row_defaults(db, user_headers):
    u = db.scalar(select(User))
    assert (u.plan, u.is_admin, u.totp_enabled, u.disabled_at) == ("free", False, False, None)
