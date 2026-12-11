"""Round-2 red-team findings (docs/security/round-2.md): CT2-01 … CT2-04.

CT2-05 (agent dependency CVE) is covered by the dependency-audit CI job.
"""

import json
import logging
from unittest.mock import MagicMock

import jwt
import pytest
import redis
from fastapi.testclient import TestClient
from sqlalchemy.exc import DataError

from app.api.deps import SECURE_SESSION_COOKIE, SESSION_COOKIE
from app.core import db as core_db
from app.core.security import JWT_ALGORITHM, create_access_token
from app.ingest.stream import get_redis
from app.main import app, create_app
from app.schemas import FlowRecord
from tests.conftest import TEST_PASSWORD, enroll_agent, make_flow, register_and_login

API = "/api/v1"
CSRF = {"X-CyberTron-CSRF": "1"}

NUL = "\u0000"
# Characters that reorder/garble displayed text (CT2-02).
UNSAFE = ["‮", "‭", "‪", "⁦", "⁩", "‎", "‏", "؜",
          "\x07", "\n", "\r", "\t", "\x1b", "\x7f", "\x85", "\x9b"]  # fmt: skip


def _token(client, headers) -> str:
    r = client.post(f"{API}/agents/enrollment-tokens", json={}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["token"]


def _agent_hdr(creds) -> dict:
    return {"Authorization": f"Bearer {creds['api_key']}"}


def _agent(client, headers, agent_id) -> dict:
    return next(
        a for a in client.get(f"{API}/agents", headers=headers).json() if a["id"] == agent_id
    )


# ====================================================================== CT2-01: NUL -> 422
class TestNulRejected:
    @pytest.mark.parametrize("field", ["name", "hostname", "os", "agent_version", "token"])
    def test_enroll(self, client, user_headers, field):
        token = _token(client, user_headers)
        body = {"token": token, "name": "laptop"}
        body[field] = (token if field == "token" else "dev") + NUL + "x"
        r = client.post(f"{API}/agents/enroll", json=body)
        assert r.status_code == 422, r.text
        # the token was not consumed by the rejected request
        r = client.post(f"{API}/agents/enroll", json={"token": token, "name": "laptop"})
        assert r.status_code == 201, r.text

    @pytest.mark.parametrize("field", ["hostname", "os", "agent_version"])
    def test_heartbeat(self, client, agent_creds, field):
        body = {"ips": ["10.0.0.5"], field: "h" + NUL + "e"}
        r = client.post(f"{API}/agents/heartbeat", json=body, headers=_agent_hdr(agent_creds))
        assert r.status_code == 422, r.text

    @pytest.mark.parametrize(
        "body",
        [
            {"action": "deny", "field": "dst_ip", "value": "9.9.9.9", "reason": "b" + NUL + "d"},
            {"action": "deny", "field": "server_name", "value": "evil" + NUL + ".com"},
            {"action": "deny", "field": "dst_ip", "value": "9.9.9.9" + NUL},
        ],
    )
    def test_rules(self, client, user_headers, body):
        r = client.post(f"{API}/rules", json=body, headers=user_headers)
        assert r.status_code == 422, r.text

    @pytest.mark.parametrize("path", ["/auth/login", "/auth/register"])
    def test_auth_email(self, client, path):
        body = {"email": "a" + NUL + "@example.com", "password": TEST_PASSWORD}
        assert client.post(f"{API}{path}", json=body).status_code == 422

    def test_invite_code(self, client, user_headers, settings, monkeypatch):
        monkeypatch.setattr(settings, "allow_registration", False)
        body = {"email": "new@example.com", "password": TEST_PASSWORD, "invite_code": "cti_" + NUL}
        assert client.post(f"{API}/auth/register", json=body).status_code == 422

    def test_promote_body(self, client, user_headers):
        r = client.post(
            f"{API}/alerts/00000000-0000-0000-0000-000000000000/promote",
            json={"action": "deny" + NUL},
            headers=user_headers,
        )
        assert r.status_code == 422


def test_get_db_rolls_back_on_error(monkeypatch):
    session = MagicMock()
    monkeypatch.setattr(core_db, "get_sessionmaker", lambda: lambda: session)
    gen = core_db.get_db()
    assert next(gen) is session
    with pytest.raises(RuntimeError):
        gen.throw(RuntimeError("boom"))
    session.rollback.assert_called_once()
    session.close.assert_called_once()


def test_get_db_no_rollback_on_success(monkeypatch):
    session = MagicMock()
    monkeypatch.setattr(core_db, "get_sessionmaker", lambda: lambda: session)
    gen = core_db.get_db()
    next(gen)
    with pytest.raises(StopIteration):
        next(gen)
    session.rollback.assert_not_called()
    session.close.assert_called_once()


def test_data_error_maps_to_422():
    """Any DataError that slips past the schemas (e.g. Postgres refusing NUL) -> 422, not 500."""
    fresh = create_app()

    @fresh.post("/boom")
    def boom():
        raise DataError("INSERT ...", {"name": "x"}, Exception("text cannot contain NUL"))

    with TestClient(fresh, raise_server_exceptions=False) as c:
        r = c.post("/boom")
    assert r.status_code == 422
    assert r.json() == {"detail": "invalid_input"}
    assert "INSERT" not in r.text


# ====================================================================== CT2-02: bidi / controls
class TestUnsafeCharacters:
    @pytest.mark.parametrize("ch", UNSAFE)
    def test_enroll_name_rejected(self, client, user_headers, ch):
        token = _token(client, user_headers)
        body = {"token": token, "name": f"CyberTron Server {ch}your-console"}
        r = client.post(f"{API}/agents/enroll", json=body)
        assert r.status_code == 422, r.text
        assert "control or text-direction" in r.text

    def test_red_team_poc_name_rejected(self, client, user_headers):
        token = _token(client, user_headers)
        body = {"token": token, "name": "CyberTron Server ‮\u0007\nyour-console"}
        assert client.post(f"{API}/agents/enroll", json=body).status_code == 422

    @pytest.mark.parametrize("name", ["Café laptop", "Küche-Tablet 🙂", "ノートPC", "Mum's iPad"])
    def test_ordinary_unicode_names_still_accepted(self, client, user_headers, name):
        token = _token(client, user_headers)
        r = client.post(f"{API}/agents/enroll", json={"token": token, "name": name})
        assert r.status_code == 201, r.text
        assert _agent(client, user_headers, r.json()["agent_id"])["name"] == name

    def test_blank_name_rejected(self, client, user_headers):
        token = _token(client, user_headers)
        assert (
            client.post(f"{API}/agents/enroll", json={"token": token, "name": "   "}).status_code
            == 422
        )

    def test_enroll_machine_fields_sanitised(self, client, user_headers):
        token = _token(client, user_headers)
        body = {"token": token, "name": "pc", "hostname": "‭admin\r\n", "os": "Lin‏ux"}
        r = client.post(f"{API}/agents/enroll", json=body)
        assert r.status_code == 201, r.text
        agent = _agent(client, user_headers, r.json()["agent_id"])
        assert agent["hostname"] == "admin" and agent["os"] == "Linux"

    def test_heartbeat_sanitised_not_rejected(self, client, user_headers, agent_creds):
        body = {
            "ips": ["10.0.0.5"],
            "hostname": "‮CyberTron\u0007 server",
            "os": "\x1b[31mLinux",
            "agent_version": "0.1\n",
        }
        r = client.post(f"{API}/agents/heartbeat", json=body, headers=_agent_hdr(agent_creds))
        assert r.status_code == 200, r.text
        agent = _agent(client, user_headers, agent_creds["agent_id"])
        assert agent["hostname"] == "CyberTron server"
        assert agent["os"] == "[31mLinux"
        assert agent["agent_version"] == "0.1"

    def test_heartbeat_all_unsafe_keeps_previous(self, client, user_headers, agent_creds):
        hdr = _agent_hdr(agent_creds)
        client.post(f"{API}/agents/heartbeat", json={"ips": [], "hostname": "box"}, headers=hdr)
        r = client.post(f"{API}/agents/heartbeat", json={"ips": [], "hostname": "‮‭"}, headers=hdr)
        assert r.status_code == 200
        assert _agent(client, user_headers, agent_creds["agent_id"])["hostname"] == "box"

    def test_flow_strings_sanitised(self):
        rec = FlowRecord.model_validate(
            make_flow(requested_server_name="evil\r\nX‮.com", application_name="TLS⁦")
        )
        assert rec.requested_server_name == "evilX.com"
        assert rec.application_name == "TLS"

    def test_ingest_sanitises_instead_of_dropping(
        self, client, agent_creds, redis_client, settings
    ):
        flows = [make_flow(requested_server_name="evil\r\nX"), make_flow(dst_port=80)]
        r = client.post(
            f"{API}/ingest/batch", json={"flows": flows}, headers=_agent_hdr(agent_creds)
        )
        assert r.status_code == 202 and r.json() == {"accepted": 2}
        (_, fields), *_ = redis_client.xrange(settings.flow_stream)
        assert json.loads(fields["flows"])[0]["requested_server_name"] == "evilX"

    @pytest.mark.parametrize("ch", ["‮", "\n", "\x07"])
    def test_rule_reason_rejected(self, client, user_headers, ch):
        body = {"action": "deny", "field": "dst_ip", "value": "9.9.9.9", "reason": f"bad{ch}x"}
        r = client.post(f"{API}/rules", json=body, headers=user_headers)
        assert r.status_code == 422, r.text

    def test_rule_reason_plain_ok(self, client, user_headers):
        body = {"action": "deny", "field": "dst_ip", "value": "9.9.9.9", "reason": "Böse – blocked"}
        assert client.post(f"{API}/rules", json=body, headers=user_headers).status_code == 201

    def test_email_with_bidi_rejected(self, client):
        body = {"email": "admin‮@example.com", "password": TEST_PASSWORD}
        assert client.post(f"{API}/auth/register", json=body).status_code == 422


# ====================================================================== CT2-03: revocation
def _login(client, email) -> str:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _bearer(tok: str) -> dict:
    return {"Authorization": f"Bearer {tok}"}


def _me(client, tok: str) -> int:
    return client.get(f"{API}/auth/me", headers=_bearer(tok)).status_code


class TestSessionRevocation:
    def test_token_rejected_after_logout(self, client):
        register_and_login(client, "s@example.com")
        tok = _login(client, "s@example.com")
        assert _me(client, tok) == 200
        r = client.post(f"{API}/auth/logout", headers=_bearer(tok) | CSRF)
        assert r.status_code == 204
        assert _me(client, tok) == 401  # was 200 before the fix (red-team PoC)

    def test_other_sessions_survive_single_logout(self, client):
        register_and_login(client, "s@example.com")
        a, b = _login(client, "s@example.com"), _login(client, "s@example.com")
        assert a != b  # distinct jti
        client.post(f"{API}/auth/logout", headers=_bearer(a))
        assert _me(client, a) == 401
        assert _me(client, b) == 200

    def test_logout_ttl_matches_remaining_lifetime(self, client, redis_client, settings):
        register_and_login(client, "s@example.com")
        tok = _login(client, "s@example.com")
        client.post(f"{API}/auth/logout", headers=_bearer(tok))
        jti = jwt.decode(tok, options={"verify_signature": False})["jti"]
        ttl = redis_client.ttl(f"revoked_jti:{jti}")
        assert 0 < ttl <= settings.jwt_expire_minutes * 60 + 1

    def test_cookie_logout_revokes_cookie_token(self, client):
        register_and_login(client, "s@example.com")
        tok = _login(client, "s@example.com")
        cookie = {"Cookie": f"{SECURE_SESSION_COOKIE}={tok}"}
        assert client.get(f"{API}/auth/me", headers=cookie).status_code == 200
        assert client.post(f"{API}/auth/logout", headers=cookie | CSRF).status_code == 204
        assert client.get(f"{API}/auth/me", headers=cookie).status_code == 401

    def test_logout_all_rejects_every_session(self, client):
        register_and_login(client, "s@example.com")
        a, b, c = (_login(client, "s@example.com") for _ in range(3))
        r = client.post(f"{API}/auth/logout-all", headers=_bearer(a))
        assert r.status_code == 204
        assert r.headers.get("set-cookie", "").lower().count("max-age=0") == 1
        assert [_me(client, t) for t in (a, b, c)] == [401, 401, 401]
        # signing in again works and the new session is valid
        assert _me(client, _login(client, "s@example.com")) == 200

    def test_logout_all_only_affects_that_user(self, client):
        register_and_login(client, "s@example.com")
        other = register_and_login(client, "o@example.com")
        client.post(f"{API}/auth/logout-all", headers=_bearer(_login(client, "s@example.com")))
        assert client.get(f"{API}/auth/me", headers=other).status_code == 200

    def test_logout_all_requires_auth_and_csrf(self, client):
        assert client.post(f"{API}/auth/logout-all").status_code == 401
        register_and_login(client, "s@example.com")
        tok = _login(client, "s@example.com")
        cookie = {"Cookie": f"{SECURE_SESSION_COOKIE}={tok}"}
        assert client.post(f"{API}/auth/logout-all", headers=cookie).status_code == 403
        assert _me(client, tok) == 200
        assert client.post(f"{API}/auth/logout-all", headers=cookie | CSRF).status_code == 204
        assert _me(client, tok) == 401

    def test_legacy_token_without_jti_rejected(self, client, settings, db):
        headers = register_and_login(client, "s@example.com")
        uid = client.get(f"{API}/auth/me", headers=headers).json()["id"]
        legacy = jwt.encode(
            {"sub": uid, "typ": "user", "exp": 4_102_444_800}, settings.secret_key, JWT_ALGORITHM
        )
        assert _me(client, legacy) == 401

    def test_stale_token_version_rejected(self, client):
        headers = register_and_login(client, "s@example.com")
        uid = client.get(f"{API}/auth/me", headers=headers).json()["id"]
        import uuid

        assert _me(client, create_access_token(uuid.UUID(uid), token_version=7)) == 401

    def test_logout_without_token_still_204(self, client):
        r = client.post(f"{API}/auth/logout")
        assert r.status_code == 204

    def test_redis_down_logout_still_clears_cookie(self, client, caplog):
        register_and_login(client, "s@example.com")
        tok = _login(client, "s@example.com")
        broken = MagicMock()
        broken.set.side_effect = redis.ConnectionError("down")
        broken.exists.side_effect = redis.ConnectionError("down")
        app.dependency_overrides[get_redis] = lambda: broken
        with caplog.at_level(logging.WARNING, logger="cybertron.sessions"):
            r = client.post(f"{API}/auth/logout", headers=_bearer(tok))
        assert r.status_code == 204
        assert "max-age=0" in r.headers["set-cookie"].lower()
        assert "logout is cookie-only" in caplog.text
        # revocation check fails open while Redis is down (documented trade-off)
        assert _me(client, tok) == 200


# ====================================================================== CT2-04: cookie prefix
class TestCookieName:
    def test_https_uses_host_prefix(self, client):
        register_and_login(client, "c@example.com")
        r = client.post(
            f"{API}/auth/login", json={"email": "c@example.com", "password": TEST_PASSWORD}
        )
        raw = r.headers["set-cookie"]
        assert raw.startswith(f"{SECURE_SESSION_COOKIE}=")
        low = raw.lower()
        assert "secure" in low and "path=/" in low and "domain" not in low
        tok = r.json()["access_token"]
        assert (
            client.get(
                f"{API}/auth/me", headers={"Cookie": f"{SECURE_SESSION_COOKIE}={tok}"}
            ).status_code
            == 200
        )
        # the unprefixed (dev) name is not honoured on an https console
        assert (
            client.get(f"{API}/auth/me", headers={"Cookie": f"{SESSION_COOKIE}={tok}"}).status_code
            == 401
        )

    def test_http_dev_keeps_plain_name(self, client, settings, monkeypatch):
        monkeypatch.setattr(settings, "public_url", "http://localhost:8080")
        register_and_login(client, "c@example.com")
        r = client.post(
            f"{API}/auth/login", json={"email": "c@example.com", "password": TEST_PASSWORD}
        )
        assert r.headers["set-cookie"].startswith(f"{SESSION_COOKIE}=")
        tok = r.json()["access_token"]
        assert (
            client.get(f"{API}/auth/me", headers={"Cookie": f"{SESSION_COOKIE}={tok}"}).status_code
            == 200
        )
        r = client.post(f"{API}/auth/logout", headers={"Cookie": f"{SESSION_COOKIE}={tok}"} | CSRF)
        assert r.headers["set-cookie"].startswith(f"{SESSION_COOKIE}=")
        assert (
            client.get(f"{API}/auth/me", headers={"Cookie": f"{SESSION_COOKIE}={tok}"}).status_code
            == 401
        )


def test_enroll_agent_helper_still_works(client, user_headers):
    assert enroll_agent(client, user_headers, name="plain-name")["api_key"].startswith("ctk_")
