"""Notifications: prefs, webhook API, alert notifier, digests (CONTRACT "Notifications")."""

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from app import notifier
from app.core import webhooks
from app.detection.engine import DetectionEngine
from app.models import Agent, Alert, AuditEvent, NotificationPrefs, Rule, User, Webhook
from app.worker import process_message
from tests.conftest import enroll_agent, mailed_secret, make_flow, register_and_login, set_plan
from tests.test_security import _alert, _flow

API = "/api/v1"
PUBLIC_IP = "93.184.216.34"


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr(webhooks, "resolve", lambda host, port: [PUBLIC_IP])


def _verify(db, *emails):
    db.execute(
        update(User).where(User.email.in_(emails)).values(email_verified_at=datetime.now(UTC))
    )
    db.commit()


def _uid(db, email):
    return db.scalar(select(User.id).where(User.email == email))


def _join(client, owner, email, outbox, role="viewer"):
    r = client.post(f"{API}/household/invites", json={"email": email, "role": role}, headers=owner)
    assert r.status_code == 201, r.text
    code = mailed_secret(outbox, email, "code")
    headers = register_and_login(client, email)
    assert (
        client.post(f"{API}/household/join", json={"code": code}, headers=headers).status_code
        == 200
    )
    return headers


@pytest.fixture
def house(client, db, outbox):
    """alice owns a family household; bob (viewer), dave (unverified) and frank (alerts off)
    are members; carol owns another household. Everyone but dave is verified."""
    alice = register_and_login(client, "alice@example.com")
    set_plan(db, "alice@example.com", "family")
    enroll_agent(client, alice, "Laptop")
    bob = _join(client, alice, "bob@example.com", outbox)
    _join(client, alice, "dave@example.com", outbox)
    frank = _join(client, alice, "frank@example.com", outbox, role="admin")
    carol = register_and_login(client, "carol@example.com")
    enroll_agent(client, carol, "Carol PC")
    _verify(db, "alice@example.com", "bob@example.com", "frank@example.com", "carol@example.com")
    r = client.put(
        f"{API}/notifications", json={"email_alerts": False, "digest": "off"}, headers=frank
    )
    assert r.status_code == 200
    outbox.clear()
    return {"alice": alice, "bob": bob, "frank": frank, "carol": carol}


def _new_alert(db, email, **kw):
    owner = _uid(db, email)
    agent = db.scalar(select(Agent).where(Agent.user_id == owner))
    flow = _flow(owner, agent.id)
    db.add(flow)
    db.flush()
    alert = _alert(owner, agent.id, flow.id)
    alert.kind = kw.pop("kind", "port_scan")
    alert.src_ip, alert.dst_ip = kw.pop("src_ip", "8.8.4.4"), kw.pop("dst_ip", "192.168.1.10")
    for k, v in kw.items():
        setattr(alert, k, v)
    db.add(alert)
    db.commit()
    return str(alert.id)


# ---------------------------------------------------------------- prefs
def test_prefs_default_and_update(client, user_headers):
    assert client.get(f"{API}/notifications", headers=user_headers).json() == {
        "email_alerts": True,
        "digest": "weekly",
    }
    r = client.put(
        f"{API}/notifications",
        json={"email_alerts": False, "digest": "daily"},
        headers=user_headers,
    )
    assert r.status_code == 200
    assert client.get(f"{API}/notifications", headers=user_headers).json() == {
        "email_alerts": False,
        "digest": "daily",
    }
    bad = client.put(f"{API}/notifications", json={"digest": "hourly"}, headers=user_headers)
    assert bad.status_code == 422


def test_prefs_are_per_person_and_exported(client, house):
    # frank turned his off in the fixture; bob (same household) still has the defaults
    assert client.get(f"{API}/notifications", headers=house["bob"]).json()["email_alerts"] is True
    r = client.get(f"{API}/account/export", headers=house["frank"])
    assert r.status_code == 200
    assert json.loads(r.content)["notification_prefs"] == {"email_alerts": False, "digest": "off"}


# ---------------------------------------------------------------- webhook API
def test_webhook_needs_plan(client, db, user_headers):
    r = client.put(
        f"{API}/notifications/webhook",
        json={"url": "https://hooks.example.com/x"},
        headers=user_headers,
    )
    assert r.status_code == 402 and r.json()["detail"] == "plan_feature"


def test_webhook_crud_roles_and_audit(client, db, house):
    alice, bob, carol = house["alice"], house["bob"], house["carol"]
    url = "https://hooks.example.com/cybertron?x=1"
    r = client.put(f"{API}/notifications/webhook", json={"url": url}, headers=bob)
    assert r.status_code == 403 and r.json()["detail"] == "read_only"
    r = client.put(f"{API}/notifications/webhook", json={"url": url}, headers=alice)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    assert r.json()["url"] == url and secret.startswith("whsec_")
    # secret is never shown again; members read the household webhook, others never do
    got = client.get(f"{API}/notifications/webhook", headers=bob).json()
    assert got == {"url": url, "enabled": True, "last_status": None, "last_sent_at": None}
    assert client.get(f"{API}/notifications/webhook", headers=carol).json()["url"] is None
    assert client.delete(f"{API}/notifications/webhook", headers=bob).status_code == 403
    assert client.post(f"{API}/notifications/webhook/test", headers=bob).status_code == 403
    assert client.delete(f"{API}/notifications/webhook", headers=alice).status_code == 204
    assert client.get(f"{API}/notifications/webhook", headers=alice).json()["url"] is None
    actions = db.scalars(
        select(AuditEvent.action).where(AuditEvent.owner_id == _uid(db, "alice@example.com"))
    ).all()
    assert {"webhook_set", "webhook_removed"} <= set(actions)


@pytest.mark.parametrize(
    "url",
    ["http://hooks.example.com/x", "https://user:pw@hooks.example.com/", "ftp://x.example.com/"],
)
def test_webhook_rejects_unsafe_url(client, house, url):
    r = client.put(f"{API}/notifications/webhook", json={"url": url}, headers=house["alice"])
    assert r.status_code == 400 and r.json()["detail"] == "invalid_webhook_url"


def test_webhook_rejects_private_resolution(client, house, monkeypatch):
    monkeypatch.setattr(webhooks, "resolve", lambda host, port: [PUBLIC_IP, "10.0.0.5"])
    r = client.put(
        f"{API}/notifications/webhook",
        json={"url": "https://rebind.example.com/"},
        headers=house["alice"],
    )
    assert r.status_code == 400


def test_webhook_test_endpoint_records_status(client, db, house, monkeypatch):
    alice = house["alice"]
    assert client.post(f"{API}/notifications/webhook/test", headers=alice).status_code == 404
    client.put(
        f"{API}/notifications/webhook", json={"url": "https://h.example.com/"}, headers=alice
    )
    sent = []
    monkeypatch.setattr(webhooks, "post", lambda url, secret, p: sent.append(p) or (True, "204"))
    r = client.post(f"{API}/notifications/webhook/test", headers=alice)
    assert r.json() == {"ok": True, "status": "204"}
    assert sent[0]["event"] == "webhook.test"
    got = client.get(f"{API}/notifications/webhook", headers=alice).json()
    assert got["last_status"] == "204" and got["last_sent_at"] is not None


# ---------------------------------------------------------------- worker -> notifier
def test_process_message_queues_only_new_serious_alerts(db):
    user = User(email="t@example.com", password_hash="x")
    db.add(user)
    db.flush()
    agent = Agent(user_id=user.id, name="a", key_hash=uuid.uuid4().hex, key_prefix="ctk_x")
    db.add_all([agent, Rule(user_id=None, action="deny", field="dst_port", value="4444")])
    db.commit()
    msg = {
        "user_id": str(user.id),
        "agent_id": str(agent.id),
        "flows": json.dumps([make_flow(dst_port=4444), make_flow(dst_port=4444)]),
    }
    notify: list[str] = []
    result = process_message(db, DetectionEngine(), msg, notify)
    alerts = db.scalars(select(Alert)).all()
    assert result["alerts"] == len(alerts) == 1  # the second flow is an aggregated repeat
    assert notify == [str(alerts[0].id)]


def test_is_serious():
    assert notifier.is_serious(Alert(severity="high", verdict="malicious"))
    assert notifier.is_serious(Alert(severity="medium", verdict="malicious"))
    assert not notifier.is_serious(Alert(severity="medium", verdict="suspicious"))
    assert not notifier.is_serious(Alert(severity="low", verdict="malicious"))


def test_notifier_emails_verified_opted_in_household_members_only(
    db, house, session_factory, redis_client, outbox
):
    aid = _new_alert(db, "alice@example.com")
    _new_alert(db, "carol@example.com")  # not queued: carol must not hear about anything
    notifier.enqueue_alerts(redis_client, [aid])
    assert notifier.run_notifier(session_factory, redis_client) == 2
    assert sorted(m["To"] for m in outbox) == ["alice@example.com", "bob@example.com"]
    body = outbox[0].get_content()
    assert (
        outbox[0]["Subject"]
        == "CyberTron: Port scan from an outside computer to a device on your network"
    )
    assert "https://console.test/#/warnings" in body
    assert "https://console.test/#/settings/notifications" in body
    assert "block" not in body.lower()


def test_notifier_throttles_and_summarises(db, house, session_factory, redis_client, outbox):
    notifier.enqueue_alerts(redis_client, [_new_alert(db, "alice@example.com")])
    notifier.run_notifier(session_factory, redis_client)
    outbox.clear()
    notifier.enqueue_alerts(
        redis_client,
        [_new_alert(db, "alice@example.com"), _new_alert(db, "alice@example.com", kind="botnet")],
    )
    assert notifier.run_notifier(session_factory, redis_client) == 0  # within 10 min
    assert outbox == []
    owner = str(_uid(db, "alice@example.com"))
    redis_client.delete(f"notify:throttle:{owner}")  # 10 minutes later
    assert notifier.run_notifier(session_factory, redis_client) == 2
    assert outbox[0]["Subject"] == "CyberTron: 2 serious warnings on your home network"
    assert "Laptop may be taking orders from" in outbox[0].get_content()


def test_notifier_posts_webhook_when_plan_allows(
    client, db, house, session_factory, redis_client, monkeypatch
):
    client.put(
        f"{API}/notifications/webhook",
        json={"url": "https://h.example.com/"},
        headers=house["alice"],
    )
    posted = []
    monkeypatch.setattr(webhooks, "post", lambda url, s, p: posted.append(p) or (False, "500"))
    aid = _new_alert(db, "alice@example.com")
    notifier.enqueue_alerts(redis_client, [aid])
    notifier.run_notifier(session_factory, redis_client)
    assert posted[0]["event"] == "alert.created" and posted[0]["alert"]["id"] == aid
    assert posted[0]["alert"]["device"] == "Laptop"
    db.expire_all()
    assert db.get(Webhook, _uid(db, "alice@example.com")).last_status == "500"
    # downgraded plan: no more posts
    set_plan(db, "alice@example.com", "home")
    notifier.enqueue_alerts(redis_client, [_new_alert(db, "alice@example.com")])
    notifier.run_notifier(session_factory, redis_client)
    assert len(posted) == 1


def test_notifier_survives_bad_ids(session_factory, redis_client):
    notifier.enqueue_alerts(redis_client, ["not-a-uuid", str(uuid.uuid4())])
    assert notifier.run_notifier(session_factory, redis_client) == 0
    assert redis_client.llen(notifier.QUEUE) == 0


# ---------------------------------------------------------------- digests
MONDAY_8 = datetime(2026, 12, 21, 8, 0, tzinfo=UTC)


def test_digest_all_quiet_once_per_day(db, house, session_factory, redis_client, outbox):
    db.execute(update(Agent).values(last_seen_at=MONDAY_8 - timedelta(minutes=5)))
    db.commit()
    assert notifier.run_digest(session_factory, redis_client, MONDAY_8 - timedelta(hours=2)) == 0
    # weekly (default) for alice, bob, carol; frank is off; dave is unverified
    assert notifier.run_digest(session_factory, redis_client, MONDAY_8) == 3
    assert sorted(m["To"] for m in outbox) == [
        "alice@example.com",
        "bob@example.com",
        "carol@example.com",
    ]
    assert all("All quiet" in m.get_content() for m in outbox)
    assert notifier.run_digest(session_factory, redis_client, MONDAY_8) == 0
    redis_client.delete(f"digest:pass:{MONDAY_8.date()}")  # restart mid-day: no double send
    assert notifier.run_digest(session_factory, redis_client, MONDAY_8) == 0


def test_digest_counts_and_silent_devices(client, db, house, session_factory, redis_client, outbox):
    client.put(f"{API}/notifications", json={"digest": "daily"}, headers=house["bob"])
    tuesday = MONDAY_8 + timedelta(days=1)
    alice = _uid(db, "alice@example.com")
    _new_alert(db, "alice@example.com", created_at=tuesday - timedelta(hours=3))
    _new_alert(db, "alice@example.com", created_at=tuesday - timedelta(hours=2))
    _new_alert(db, "alice@example.com", created_at=tuesday - timedelta(days=3))  # too old
    db.add(Agent(user_id=alice, name="Old phone", key_hash="f" * 64, key_prefix="ctk_y"))
    db.execute(update(Agent).where(Agent.name == "Laptop").values(last_seen_at=tuesday))
    db.commit()
    # Tuesday: only bob (daily) is due
    assert notifier.run_digest(session_factory, redis_client, tuesday) == 1
    body = outbox[0].get_content()
    assert outbox[0]["To"] == "bob@example.com" and "daily summary" in outbox[0]["Subject"]
    assert "- Laptop: 2" in body
    assert "- Old phone (never connected)" in body
    assert "All quiet" not in body


def test_prefs_row_defaults(db):
    user = User(email="p@example.com", password_hash="x")
    db.add(user)
    db.flush()
    db.add(NotificationPrefs(user_id=user.id))
    db.commit()
    row = db.get(NotificationPrefs, user.id)
    assert row.email_alerts is True and row.digest == "weekly"
