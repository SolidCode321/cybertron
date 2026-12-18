"""Phase 2 plans: limits, history windows, per-plan retention, /plans, /usage."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from app.core.plans import PLANS
from app.models import Agent, Alert, Flow, User
from app.retention import run_cleanup
from tests.conftest import enroll_agent, set_plan
from tests.test_security import _alert, _flow

API = "/api/v1"


def test_plans_public(client):
    r = client.get(f"{API}/plans")
    assert r.status_code == 200
    assert {p["plan"]: p["devices"] for p in r.json()} == {"free": 2, "home": 5, "family": 15}
    assert r.json()[2] == {"plan": "family", **PLANS["family"]}


def test_device_limit(client, db, user_headers):
    url = f"{API}/agents/enrollment-tokens"
    spare = client.post(url, json={}, headers=user_headers).json()["token"]  # made under limit
    enroll_agent(client, user_headers, "a")
    enroll_agent(client, user_headers, "b")
    r = client.post(url, json={}, headers=user_headers)
    assert r.status_code == 402 and r.json() == {"detail": "plan_device_limit"}
    r = client.post(f"{API}/agents/enroll", json={"token": spare, "name": "c"})
    assert r.status_code == 402  # the limit holds at enrolment too
    # removing a device frees a slot; the spare token is still usable
    first = client.get(f"{API}/agents", headers=user_headers).json()[0]["id"]
    client.delete(f"{API}/agents/{first}", headers=user_headers)
    assert (
        client.post(f"{API}/agents/enroll", json={"token": spare, "name": "c"}).status_code == 201
    )
    set_plan(db, "alice@example.com", "home")
    assert client.post(url, json={}, headers=user_headers).status_code == 201


def test_history_window(client, db, user_headers, agent_creds):
    user = db.scalar(select(User))
    agent = db.scalar(select(Agent))
    old = datetime.now(UTC) - timedelta(days=10)
    flow = _flow(user.id, agent.id, received_at=old)
    db.add(flow)
    db.flush()
    db.add(_alert(user.id, agent.id, flow.id, created_at=old))
    db.commit()
    for path in ("flows", "alerts"):
        assert client.get(f"{API}/{path}", headers=user_headers).json() == []
    assert client.get(f"{API}/stats", headers=user_headers).json()["alerts_open"] == 0
    set_plan(db, "alice@example.com", "home")
    for path in ("flows", "alerts"):
        assert len(client.get(f"{API}/{path}", headers=user_headers).json()) == 1
    assert client.get(f"{API}/stats", headers=user_headers).json()["alerts_open"] == 1


def test_usage(client, db, user_headers, agent_creds):
    user = db.scalar(select(User))
    agent = db.scalar(select(Agent))
    db.add_all(
        [_flow(user.id, agent.id), _flow(user.id, agent.id, datetime.now(UTC) - timedelta(days=40))]
    )
    db.commit()
    u = client.get(f"{API}/usage", headers=user_headers).json()
    assert u == {
        "plan": "free",
        "limits": {"devices": 2, "history_days": 7, "members": 0, "webhooks": False},
        "devices": 1,
        "members": 0,
        "flows_today": u["flows_today"],  # 0 or 1 around UTC midnight
        "flows_30d": 1,
    }


def test_retention_per_plan(db, settings):
    now = datetime(2026, 12, 10, 12, tzinfo=UTC)
    ids = {}
    for plan in ("free", "family"):
        u = User(email=f"{plan}@example.com", password_hash="x", plan=plan)
        db.add(u)
        db.flush()
        a = Agent(user_id=u.id, name="a", key_hash=plan[-1] * 64, key_prefix="ctk_x")
        db.add(a)
        db.flush()
        f = _flow(u.id, a.id, now - timedelta(days=8))
        db.add(f)
        db.flush()
        db.add(_alert(u.id, a.id, f.id, created_at=now - timedelta(days=8)))
        ids[plan] = u.id
    db.commit()
    counts = run_cleanup(db, settings, now=now)
    assert counts["flows"] == 1 and counts["alerts"] == 1
    db.expire_all()
    left = db.scalars(select(Flow.user_id)).all()
    assert left == [ids["family"]]
    assert db.scalar(select(func.count()).select_from(Alert)) == 1
