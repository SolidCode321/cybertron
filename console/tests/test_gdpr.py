"""GDPR: erasure, export and storage limits (docs/GDPR.md)."""

import json
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from app.models import (
    Agent,
    Alert,
    AuditEvent,
    Flow,
    HostBaseline,
    HostEvent,
    Incident,
    NotificationPrefs,
    ResponseAction,
    User,
    Webhook,
)
from app.retention import run_cleanup, trim_dead_letters
from tests.conftest import TEST_PASSWORD, enroll_agent, register_and_login

API = "/api/v1"
NOW = datetime.now(UTC)
PER_DEVICE = (Agent, Alert, Flow, HostEvent, Incident, ResponseAction)


def _alert(user_id, agent_id, incident_id=None) -> Alert:
    return Alert(
        user_id=user_id,
        agent_id=agent_id,
        incident_id=incident_id,
        severity="high",
        verdict="malicious",
        confidence=0.9,
        tier="rules",
        reason="test",
    )


def _incident(user_id, *agent_ids) -> Incident:
    return Incident(
        user_id=user_id, first_seen=NOW, last_seen=NOW, agent_ids=[str(a) for a in agent_ids]
    )


def _fill(db, user_id, agent_id) -> None:
    """One row in every table that holds data about a device."""
    inc = _incident(user_id, agent_id)
    db.add(inc)
    db.flush()
    db.add_all(
        [
            _alert(user_id, agent_id, inc.id),
            Flow(
                user_id=user_id,
                agent_id=agent_id,
                flow_start=NOW,
                flow_end=NOW,
                src_ip="192.168.1.2",
                src_port=1,
                dst_ip="203.0.113.9",
                dst_port=443,
                protocol=6,
                packets=1,
                bytes=1,
                server_name="clinic.example",
                process={"pid": 1, "name": "browser"},
            ),
            HostEvent(
                user_id=user_id, agent_id=agent_id, ts=NOW, kind="process", data={"name": "notes"}
            ),
            HostBaseline(agent_id=agent_id, key_type="exe", key="/bin/notes"),
            ResponseAction(user_id=user_id, agent_id=agent_id, kind="kill_process"),
        ]
    )
    db.commit()


def _ids(db, creds) -> tuple[uuid.UUID, uuid.UUID]:
    agent = db.get(Agent, uuid.UUID(str(creds["agent_id"])))
    return agent.user_id, agent.id


def _count(db, model, *where) -> int:
    db.expire_all()
    return db.scalar(select(func.count()).select_from(model).where(*where))


def test_erase_device_leaves_other_devices(client, db, user_headers):
    uid, gone = _ids(db, enroll_agent(client, user_headers, "gone"))
    _, kept = _ids(db, enroll_agent(client, user_headers, "kept"))
    _fill(db, uid, gone)
    _fill(db, uid, kept)
    shared = _incident(uid, gone, kept)
    db.add(shared)
    db.flush()
    db.add_all([_alert(uid, gone, shared.id), _alert(uid, kept, shared.id)])
    db.commit()
    shared_id = shared.id

    r = client.delete(f"{API}/agents/{gone}?erase=true", headers=user_headers)
    assert r.status_code == 204
    for model in (Alert, Flow, HostEvent, HostBaseline, ResponseAction):
        assert _count(db, model, model.agent_id == gone) == 0
        assert _count(db, model, model.agent_id == kept) >= 1
    assert db.get(Agent, gone) is None
    assert db.get(Incident, shared_id).agent_ids == [str(kept)]
    assert db.get(Incident, shared_id).dirty  # the analyst rewrites the report
    assert _count(db, Incident) == 2  # kept's own + the shared one


def test_erase_is_tenant_scoped(client, db, user_headers):
    uid, aid = _ids(db, enroll_agent(client, user_headers))
    _fill(db, uid, aid)
    other = register_and_login(client, "other@example.com")
    assert client.delete(f"{API}/agents/{aid}?erase=true", headers=other).status_code == 404
    assert _count(db, Flow) == 1


def test_delete_account_leaves_nothing(client, db, user_headers):
    uid, aid = _ids(db, enroll_agent(client, user_headers))
    _fill(db, uid, aid)
    email = db.get(User, uid).email
    stays = register_and_login(client, "stays@example.com")
    other_id = uuid.UUID(client.get(f"{API}/auth/me", headers=stays).json()["id"])
    db.add_all(
        [
            NotificationPrefs(user_id=uid),
            Webhook(owner_id=uid, url="https://example.com", secret="s"),  # noqa: S106
            AuditEvent(owner_id=other_id, actor_id=uid, action="member_joined", target=email),
        ]
    )
    db.commit()
    r = client.request(
        "DELETE", f"{API}/auth/me", json={"password": TEST_PASSWORD}, headers=user_headers
    )
    assert r.status_code == 204, r.text
    for model in PER_DEVICE:
        assert _count(db, model, model.user_id == uid) == 0, model
    assert _count(db, HostBaseline) == 0
    assert _count(db, NotificationPrefs, NotificationPrefs.user_id == uid) == 0
    assert _count(db, Webhook, Webhook.owner_id == uid) == 0
    # No trace of the address in the other household's activity log.
    assert _count(db, AuditEvent, AuditEvent.target == email) == 0
    assert _count(db, AuditEvent, AuditEvent.action == "member_joined") == 1


def test_export_has_everything_collected(client, db, user_headers):
    uid, aid = _ids(db, enroll_agent(client, user_headers))
    _fill(db, uid, aid)
    db.add(Webhook(owner_id=uid, url="https://example.com/hook", secret="hush"))  # noqa: S106
    db.commit()
    r = client.get(f"{API}/account/export", headers=user_headers)
    assert r.status_code == 200
    home = json.loads(r.text)["household"]
    assert home["flows"][0]["server_name"] == "clinic.example"
    assert home["flows"][0]["process"]["name"] == "browser"
    assert home["programs_and_files"][0]["data"] == {"name": "notes"}
    assert len(home["incidents"]) == len(home["actions"]) == 1
    assert home["webhook_url"] == "https://example.com/hook"
    assert "hush" not in r.text


def test_unenroll_revokes_own_key(client, db, user_headers):
    creds = enroll_agent(client, user_headers)
    key = {"Authorization": f"Bearer {creds['api_key']}"}
    assert client.post(f"{API}/agents/unenroll", headers=key).status_code == 204
    assert client.post(f"{API}/agents/unenroll", headers=key).status_code == 401
    assert client.get(f"{API}/agents", headers=user_headers).json()[0]["revoked_at"]


def test_removed_devices_expire(client, db, settings, user_headers):
    uid, old = _ids(db, enroll_agent(client, user_headers, "old"))
    _, recent = _ids(db, enroll_agent(client, user_headers, "recent"))
    db.get(Agent, old).revoked_at = NOW - timedelta(days=settings.alert_retention_days + 1)
    db.get(Agent, recent).revoked_at = NOW
    db.commit()
    assert run_cleanup(db, settings)["agents"] == 1
    assert _count(db, Agent, Agent.id == recent) == 1


def test_dead_letters_expire(redis_client, settings):
    ms = int(NOW.timestamp() * 1000)
    stream = settings.flow_dead_letter_stream
    redis_client.xadd(stream, {"flows": "old"}, id=f"{ms - 8 * 86_400_000}-0")
    redis_client.xadd(stream, {"flows": "new"}, id=f"{ms}-0")
    trim_dead_letters(redis_client, settings, NOW)
    assert [f["flows"] for _, f in redis_client.xrange(stream)] == ["new"]


def test_privacy_info_is_public(client, monkeypatch, settings):
    monkeypatch.setattr(settings, "controller_name", "Example Operator")
    assert client.get(f"{API}/privacy-info").json()["controller"] == "Example Operator"


def test_app_downloads(client, monkeypatch, settings, user_headers):
    url = "/api/v1/agents/enrollment-tokens"
    assert client.post(url, json={}, headers=user_headers).json()["app_downloads"] == {}
    monkeypatch.setattr(settings, "desktop_app_url", "https://dl.example/app/")
    assert client.post(url, json={}, headers=user_headers).json()["app_downloads"] == {
        "macos": "https://dl.example/app/CyberTron.dmg",
        "windows": "https://dl.example/app/CyberTron-Setup.exe",
    }
