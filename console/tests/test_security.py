"""Phase 1c-b: invite-only registration, cookie sessions + CSRF, rate limits, account
deletion, retention cleanup, migration 0003."""

import uuid
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path

import pytest
import redis
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, func, inspect, select

from app.core import ratelimit
from app.core.db import Base
from app.ingest.stream import get_redis
from app.main import app
from app.models import Agent, Alert, EnrollmentToken, Flow, Invite, Rule, User
from app.retention import run_cleanup
from tests.conftest import enroll_agent, make_flow, register_and_login

API = "/api/v1"
CONSOLE_DIR = Path(__file__).resolve().parent.parent
CSRF = {"X-CyberTron-CSRF": "1"}
# PUBLIC_URL is https in tests, so the session cookie carries the __Host- prefix (CT2-04).
COOKIE = "__Host-ct_session"


def _register(client, email, password="Tr0ub4dor-cyber-2026", invite_code=None, ip=None):
    body = {"email": email, "password": password}
    if invite_code is not None:
        body["invite_code"] = invite_code
    headers = {"X-Forwarded-For": ip} if ip else {}
    return client.post(f"{API}/auth/register", json=body, headers=headers)


def _login(client, email, password="Tr0ub4dor-cyber-2026", ip=None):
    headers = {"X-Forwarded-For": ip} if ip else {}
    return client.post(
        f"{API}/auth/login", json={"email": email, "password": password}, headers=headers
    )


def _session_cookie(resp) -> SimpleCookie:
    raw = resp.headers.get("set-cookie")
    assert raw, "no Set-Cookie header"
    jar = SimpleCookie()
    jar.load(raw)
    return jar


def _cookie_header(resp) -> dict:
    return {"Cookie": f"{COOKIE}={_session_cookie(resp)[COOKIE].value}"}


# ------------------------------------------------------------ registration / invites
class TestRegistration:
    def test_open_when_allowed(self, client, settings, monkeypatch):
        monkeypatch.setattr(settings, "allow_registration", True)
        register_and_login(client, "a@example.com")
        assert client.get(f"{API}/auth/registration").json() == {"open": True}
        assert _register(client, "b@example.com").status_code == 201

    def test_first_user_always_allowed(self, client, settings, monkeypatch):
        monkeypatch.setattr(settings, "allow_registration", False)
        assert client.get(f"{API}/auth/registration").json() == {"open": True}
        assert _register(client, "first@example.com").status_code == 201
        assert client.get(f"{API}/auth/registration").json() == {"open": False}
        r = _register(client, "second@example.com")
        assert r.status_code == 403 and r.json() == {"detail": "invite_required"}

    def test_invite_flow_single_use(self, client, settings, monkeypatch):
        monkeypatch.setattr(settings, "allow_registration", False)
        headers = register_and_login(client, "owner@example.com")
        r = client.post(f"{API}/auth/invites", headers=headers)
        assert r.status_code == 201, r.text
        inv = r.json()
        assert inv["code"].startswith("cti_") and len(inv["code"]) > 20
        assert inv["invite_url"] == f"https://console.test/#/register?invite={inv['code']}"
        expires = datetime.fromisoformat(inv["expires_at"])
        assert timedelta(days=6, hours=23) < expires - datetime.now(UTC) <= timedelta(days=7)

        listed = client.get(f"{API}/auth/invites", headers=headers).json()
        assert len(listed) == 1 and set(listed[0]) == {"id", "expires_at", "created_at"}

        assert _register(client, "guest@example.com", invite_code=inv["code"]).status_code == 201
        assert _login(client, "guest@example.com").status_code == 200
        # single use
        r = _register(client, "guest2@example.com", invite_code=inv["code"])
        assert r.status_code == 403 and r.json() == {"detail": "invite_required"}
        assert client.get(f"{API}/auth/invites", headers=headers).json() == []

    def test_wrong_and_expired_invite(self, client, settings, monkeypatch, db):
        monkeypatch.setattr(settings, "allow_registration", False)
        headers = register_and_login(client, "owner@example.com")
        code = client.post(f"{API}/auth/invites", headers=headers).json()["code"]

        r = _register(client, "x@example.com", invite_code="cti_wrong")
        assert r.status_code == 403 and r.json()["detail"] == "invite_required"

        inv = db.scalar(select(Invite))
        inv.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        db.commit()
        r = _register(client, "x@example.com", invite_code=code)
        assert r.status_code == 403
        assert client.get(f"{API}/auth/invites", headers=headers).json() == []

    def test_duplicate_email_does_not_consume_invite(self, client, settings, monkeypatch):
        monkeypatch.setattr(settings, "allow_registration", False)
        headers = register_and_login(client, "owner@example.com")
        code = client.post(f"{API}/auth/invites", headers=headers).json()["code"]
        assert _register(client, "owner@example.com", invite_code=code).status_code == 409
        assert _register(client, "new@example.com", invite_code=code).status_code == 201

    def test_invites_require_auth(self, client):
        assert client.post(f"{API}/auth/invites").status_code == 401
        assert client.get(f"{API}/auth/invites").status_code == 401


# ------------------------------------------------------------ cookie sessions + CSRF
class TestCookieSession:
    def test_login_sets_httponly_strict_cookie(self, client, settings):
        _register(client, "c@example.com")
        r = _login(client, "c@example.com")
        assert r.status_code == 200 and r.json()["access_token"]
        morsel = _session_cookie(r)[COOKIE]
        assert morsel.value == r.json()["access_token"]
        assert morsel["httponly"] is True
        assert morsel["samesite"].lower() == "strict"
        assert morsel["path"] == "/"
        assert morsel["max-age"] == str(settings.jwt_expire_minutes * 60)
        assert morsel["secure"] is True  # PUBLIC_URL is https in tests

    def test_cookie_not_secure_on_http(self, client, settings, monkeypatch):
        monkeypatch.setattr(settings, "public_url", "http://localhost:8080")
        _register(client, "h@example.com")
        assert not _session_cookie(_login(client, "h@example.com"))["ct_session"]["secure"]

    def test_cookie_auth_and_csrf(self, client):
        _register(client, "c@example.com")
        cookie = _cookie_header(_login(client, "c@example.com"))
        # reads work with the cookie alone
        r = client.get(f"{API}/auth/me", headers=cookie)
        assert r.status_code == 200 and r.json()["email"] == "c@example.com"
        # state-changing without the CSRF header -> 403
        r = client.post(f"{API}/agents/enrollment-tokens", json={}, headers=cookie)
        assert r.status_code == 403 and r.json() == {"detail": "csrf"}
        r = client.post(
            f"{API}/agents/enrollment-tokens", json={}, headers=cookie | {"X-CyberTron-CSRF": "0"}
        )
        assert r.status_code == 403
        # with the header -> ok
        r = client.post(f"{API}/agents/enrollment-tokens", json={}, headers=cookie | CSRF)
        assert r.status_code == 201

    def test_bearer_is_csrf_exempt(self, client):
        headers = register_and_login(client, "b@example.com")
        r = client.post(f"{API}/agents/enrollment-tokens", json={}, headers=headers)
        assert r.status_code == 201

    def test_invalid_cookie_401(self, client):
        r = client.get(f"{API}/auth/me", headers={"Cookie": f"{COOKIE}=garbage"})
        assert r.status_code == 401

    def test_logout_clears_cookie(self, client):
        r = client.post(f"{API}/auth/logout")
        assert r.status_code == 204
        morsel = _session_cookie(r)[COOKIE]
        assert morsel.value == ""
        assert morsel["max-age"] == "0"
        assert morsel["httponly"] is True


# ------------------------------------------------------------ rate limits
class _BrokenRedis:
    def pipeline(self):
        raise redis.ConnectionError("down")

    def get(self, *_a):
        raise redis.ConnectionError("down")

    def delete(self, *_a):
        raise redis.ConnectionError("down")


class TestRateLimits:
    def test_login_ip_limit_and_window_reset(self, client, monkeypatch):
        t = [1_000_040.0]  # 20 s into a minute window
        monkeypatch.setattr(ratelimit, "now", lambda: t[0])
        _register(client, "r@example.com")
        for i in range(10):
            # distinct emails so the per-email failure limit is not what triggers
            assert _login(client, f"nobody{i}@example.com", ip="203.0.113.9").status_code == 401
        r = _login(client, "r@example.com", ip="203.0.113.9")
        assert r.status_code == 429 and r.json() == {"detail": "rate_limited"}
        assert r.headers["Retry-After"] == "40"
        # a different client IP (right-most untrusted X-Forwarded-For hop) is unaffected
        assert _login(client, "r@example.com", ip="203.0.113.9, 198.51.100.7").status_code == 200
        # next window
        t[0] += 60
        assert _login(client, "r@example.com", ip="203.0.113.9").status_code == 200

    def test_login_failures_per_email_and_ip(self, client, monkeypatch):
        t = [2_000_000.0]
        monkeypatch.setattr(ratelimit, "now", lambda: t[0])
        _register(client, "f@example.com")
        for _ in range(5):
            r = _login(client, "f@example.com", password="wrong-pass", ip="192.0.2.1")
            assert r.status_code == 401
        # that address is now refused, even with the right password ...
        r = _login(client, "f@example.com", ip="192.0.2.1")
        assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
        # ... other accounts from the same address are not (only the login-ip limit applies)
        assert _login(client, "other@example.com", ip="192.0.2.1").status_code == 401
        t[0] += 900
        assert _login(client, "f@example.com", ip="192.0.2.1").status_code == 200

    def test_successful_login_resets_failures(self, client, monkeypatch):
        monkeypatch.setattr(ratelimit, "now", lambda: 3_000_000.0)
        _register(client, "s@example.com")
        for i in range(4):
            _login(client, "s@example.com", password="wrong-pass", ip=f"192.0.2.{i}")
        assert _login(client, "s@example.com", ip="192.0.2.50").status_code == 200
        for i in range(4):
            r = _login(client, "s@example.com", password="wrong-pass", ip=f"192.0.2.{10 + i}")
            assert r.status_code == 401

    def test_register_limit(self, client, monkeypatch):
        monkeypatch.setattr(ratelimit, "now", lambda: 4_000_000.0)
        for i in range(5):
            assert _register(client, f"u{i}@example.com", ip="203.0.113.1").status_code == 201
        r = _register(client, "u5@example.com", ip="203.0.113.1")
        assert r.status_code == 429 and "Retry-After" in r.headers
        assert _register(client, "u5@example.com", ip="203.0.113.2").status_code == 201

    def test_enroll_limit(self, client, user_headers, monkeypatch):
        monkeypatch.setattr(ratelimit, "now", lambda: 5_000_000.0)
        for _ in range(20):
            r = client.post(
                f"{API}/agents/enroll",
                json={"token": "cte_bogus", "name": "x"},
                headers={"X-Forwarded-For": "203.0.113.5"},
            )
            assert r.status_code == 401
        r = client.post(
            f"{API}/agents/enroll",
            json={"token": "cte_bogus", "name": "x"},
            headers={"X-Forwarded-For": "203.0.113.5"},
        )
        assert r.status_code == 429

    def test_fail_open_when_redis_down(self, client, caplog):
        app.dependency_overrides[get_redis] = lambda: _BrokenRedis()
        _register(client, "o@example.com")
        with caplog.at_level("WARNING", logger="cybertron.ratelimit"):
            for _ in range(15):
                assert _login(client, "o@example.com", ip="203.0.113.3").status_code == 200
        assert "failing open" in caplog.text


# ------------------------------------------------------------ account deletion
class TestAccountDeletion:
    def test_wrong_password_403(self, client, user_headers):
        r = client.request(
            "DELETE", f"{API}/auth/me", json={"password": "nope-nope"}, headers=user_headers
        )
        assert r.status_code == 403 and r.json()["detail"] == "invalid_password"
        assert client.get(f"{API}/auth/me", headers=user_headers).status_code == 200

    def test_requires_auth_and_csrf(self, client):
        assert client.request("DELETE", f"{API}/auth/me", json={"password": "x"}).status_code == 401
        _register(client, "d@example.com")
        cookie = _cookie_header(_login(client, "d@example.com"))
        r = client.request(
            "DELETE", f"{API}/auth/me", json={"password": "Tr0ub4dor-cyber-2026"}, headers=cookie
        )
        assert r.status_code == 403 and r.json()["detail"] == "csrf"

    def test_cascade(self, client, db, settings, monkeypatch):
        headers = register_and_login(client, "gone@example.com")
        other = register_and_login(client, "stays@example.com")
        creds = enroll_agent(client, headers)
        other_creds = enroll_agent(client, other)
        agent_id = creds["agent_id"]
        client.post(f"{API}/agents/enrollment-tokens", json={}, headers=headers)
        client.post(f"{API}/auth/invites", headers=headers)
        r = client.post(
            f"{API}/rules",
            json={"action": "deny", "field": "dst_ip", "value": "203.0.113.66"},
            headers=headers,
        )
        assert r.status_code == 201, r.text
        user = db.scalar(select(User).where(User.email == "gone@example.com"))
        other_user = db.scalar(select(User).where(User.email == "stays@example.com"))
        for uid, aid in ((user.id, agent_id), (other_user.id, other_creds["agent_id"])):
            f = _flow(uid, uuid.UUID(str(aid)))
            db.add(f)
            db.flush()
            db.add(_alert(uid, uuid.UUID(str(aid)), f.id))
        db.commit()

        # someone registered with one of "gone"'s invites: their account must survive
        monkeypatch.setattr(settings, "allow_registration", False)
        code = client.post(f"{API}/auth/invites", headers=headers).json()["code"]
        assert _register(client, "invited@example.com", invite_code=code).status_code == 201

        r = client.request(
            "DELETE", f"{API}/auth/me", json={"password": "Tr0ub4dor-cyber-2026"}, headers=headers
        )
        assert r.status_code == 204
        assert _session_cookie(r)[COOKIE]["max-age"] == "0"
        uid = user.id
        db.expire_all()
        for model in (Agent, Flow, Alert, Rule, EnrollmentToken, Invite):
            q = select(func.count()).select_from(model).where(model.user_id == uid)
            assert db.scalar(q) == 0
        assert db.get(User, uid) is None
        assert db.scalar(select(func.count()).select_from(Flow)) == 1  # the other tenant's
        assert db.scalar(select(func.count()).select_from(Alert)) == 1
        assert db.scalar(select(User).where(User.email == "invited@example.com")) is not None
        assert client.get(f"{API}/auth/me", headers=headers).status_code == 401
        assert _login(client, "gone@example.com").status_code == 401
        assert client.get(f"{API}/agents", headers=other).json()[0]["id"] == other_creds["agent_id"]


# ------------------------------------------------------------ retention
def _flow(user_id, agent_id, received_at=None):
    rec = make_flow()
    return Flow(
        user_id=user_id,
        agent_id=agent_id,
        received_at=received_at or datetime.now(UTC),
        flow_start=datetime.fromtimestamp(rec["flow_start_ms"] / 1000, UTC),
        flow_end=datetime.fromtimestamp(rec["flow_end_ms"] / 1000, UTC),
        src_ip=rec["src_ip"],
        src_port=rec["src_port"],
        dst_ip=rec["dst_ip"],
        dst_port=rec["dst_port"],
        protocol=rec["protocol"],
        packets=1,
        bytes=60,
    )


def _alert(user_id, agent_id, flow_id, created_at=None):
    return Alert(
        user_id=user_id,
        agent_id=agent_id,
        flow_id=flow_id,
        created_at=created_at or datetime.now(UTC),
        severity="high",
        verdict="malicious",
        confidence=0.9,
        tier="rules",
        reason="test",
    )


class TestRetention:
    @pytest.fixture
    def tenant(self, db):
        # family keeps 365 days: only the global limits apply (per-plan: test_plans.py)
        user = User(email="ret@example.com", password_hash="x", plan="family")
        db.add(user)
        db.flush()
        agent = Agent(user_id=user.id, name="a", key_hash="k" * 64, key_prefix="ctk_x")
        db.add(agent)
        db.commit()
        return user, agent

    def test_cleanup(self, db, settings, tenant):
        user, agent = tenant
        now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
        old = now - timedelta(days=31)
        recent = now - timedelta(days=29)
        old_flows = [_flow(user.id, agent.id, old) for _ in range(7)]
        new_flows = [_flow(user.id, agent.id, recent) for _ in range(3)]
        db.add_all(old_flows + new_flows)
        db.flush()
        # alert on an old flow (survives with flow_id NULL), and an alert past 365 days
        keep_alert = _alert(user.id, agent.id, old_flows[0].id, created_at=old)
        gone_alert = _alert(user.id, agent.id, None, created_at=now - timedelta(days=366))
        db.add_all([keep_alert, gone_alert])
        tok = lambda **kw: EnrollmentToken(  # noqa: E731
            user_id=user.id, token_hash=kw.pop("h"), **kw
        )
        db.add_all(
            [
                # used, 8 days old -> deleted
                tok(
                    h="a" * 64,
                    created_at=now - timedelta(days=8),
                    expires_at=now - timedelta(days=8) + timedelta(hours=1),
                    used_at=now - timedelta(days=8),
                ),
                # expired 2 days ago but created 3 days ago -> kept (grace)
                tok(
                    h="b" * 64,
                    created_at=now - timedelta(days=3),
                    expires_at=now - timedelta(days=2),
                ),
                # unused, expired, 10 days old -> deleted
                tok(
                    h="c" * 64,
                    created_at=now - timedelta(days=10),
                    expires_at=now - timedelta(days=10) + timedelta(hours=1),
                ),
            ]
        )
        db.add_all(
            [
                Invite(
                    user_id=user.id,
                    code_hash="d" * 64,
                    created_at=now - timedelta(days=8),
                    expires_at=now - timedelta(days=1),
                ),
                Invite(
                    user_id=user.id,
                    code_hash="e" * 64,
                    created_at=now - timedelta(days=1),
                    expires_at=now + timedelta(days=6),
                ),
            ]
        )
        db.commit()
        keep_alert_id = keep_alert.id

        counts = run_cleanup(db, settings, now=now, batch_size=3)  # several batches
        assert counts == {
            "flows": 7,
            "alerts": 1,
            "enrollment_tokens": 2,
            "invites": 1,
            "user_tokens": 0,
            "audit_events": 0,
            "host_events": 0,
            "incidents": 0,
            "response_actions": 0,
            "agents": 0,
        }
        db.expire_all()
        assert db.scalar(select(func.count()).select_from(Flow)) == 3
        survivor = db.get(Alert, keep_alert_id)
        assert survivor is not None and survivor.flow_id is None
        assert db.scalar(select(func.count()).select_from(EnrollmentToken)) == 1
        assert db.scalar(select(func.count()).select_from(Invite)) == 1
        # idempotent
        assert run_cleanup(db, settings, now=now) == {
            "flows": 0,
            "alerts": 0,
            "enrollment_tokens": 0,
            "invites": 0,
            "user_tokens": 0,
            "audit_events": 0,
            "host_events": 0,
            "incidents": 0,
            "response_actions": 0,
            "agents": 0,
        }

    def test_retention_configurable(self, db, settings, tenant, monkeypatch):
        user, agent = tenant
        now = datetime(2026, 12, 10, tzinfo=UTC)
        db.add(_flow(user.id, agent.id, now - timedelta(days=2)))
        db.commit()
        assert run_cleanup(db, settings, now=now)["flows"] == 0
        monkeypatch.setattr(settings, "flow_retention_days", 1)
        assert run_cleanup(db, settings, now=now)["flows"] == 1

    def test_defaults_match_contract(self, settings):
        from app.core.config import Settings

        fresh = Settings(_env_file=None)
        assert fresh.flow_retention_days == 30
        assert fresh.alert_retention_days == 365
        assert fresh.rate_limit_login_per_minute == 10
        assert fresh.rate_limit_login_failures == 5
        assert fresh.rate_limit_login_failure_window_s == 900
        assert fresh.rate_limit_register_per_hour == 5
        assert fresh.rate_limit_enroll_per_hour == 20
        assert fresh.invite_ttl_days == 7


# ------------------------------------------------------------ migration 0003
def test_migration_0003_upgrade_diff_downgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'm3.db'}"
    cfg = Config(str(CONSOLE_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    insp = inspect(engine)
    assert "invites" in insp.get_table_names()
    assert "ix_flows_received_at" in {i["name"] for i in insp.get_indexes("flows")}
    assert "ix_alerts_flow_id" in {i["name"] for i in insp.get_indexes("alerts")}
    with engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []

    command.downgrade(cfg, "0002_ux_scoping")
    insp = inspect(engine)
    assert "invites" not in insp.get_table_names()
    assert "ix_flows_received_at" not in {i["name"] for i in insp.get_indexes("flows")}
    command.upgrade(cfg, "head")
    assert "invites" in inspect(engine).get_table_names()
    engine.dispose()
