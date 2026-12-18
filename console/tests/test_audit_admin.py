"""Phase 2: audit log, device rename, data export, operator admin."""

import json

from sqlalchemy import select

from app import admin as admin_cli
from app.models import AuditEvent, User
from tests.conftest import TEST_PASSWORD, enroll_agent, register_and_login

API = "/api/v1"


def actions(client, headers, **params) -> list[str]:
    r = client.get(f"{API}/audit", params=params, headers=headers)
    assert r.status_code == 200, r.text
    return [e["action"] for e in r.json()]


def test_rename_device_and_audit(client, user_headers, agent_creds):
    aid = agent_creds["agent_id"]
    url = f"{API}/agents/{aid}"
    assert client.patch(url, json={"name": " "}, headers=user_headers).status_code == 422
    assert client.patch(url, json={"name": "a‮b"}, headers=user_headers).status_code == 422
    r = client.patch(url, json={"name": "Kitchen PC"}, headers=user_headers)
    assert r.status_code == 200 and r.json()["name"] == "Kitchen PC"
    client.post(
        f"{API}/rules",
        json={"action": "deny", "field": "dst_ip", "value": "1.2.3.4"},
        headers=user_headers,
    )
    client.delete(url, headers=user_headers)
    log = actions(client, user_headers)
    assert log[:4] == ["device_removed", "rule_created", "device_renamed", "device_added"]
    assert "login" in log
    entry = client.get(f"{API}/audit", params={"limit": 1}, headers=user_headers).json()[0]
    assert entry["actor_email"] == "alice@example.com" and entry["target"] == "Kitchen PC"
    older = actions(client, user_headers, before=entry["created_at"])
    assert "device_removed" not in older


def test_failed_login_audited(client, user_headers):
    client.post(f"{API}/auth/login", json={"email": "alice@example.com", "password": "nope"})
    assert "login_failed" in actions(client, user_headers)


def test_export(client, user_headers, agent_creds):
    r = client.get(f"{API}/account/export", headers=user_headers)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    assert 'filename="cybertron-export.json"' in r.headers["content-disposition"]
    data = json.loads(r.content)
    assert data["profile"]["email"] == "alice@example.com"
    assert data["membership"] is None
    assert [d["id"] for d in data["household"]["devices"]] == [agent_creds["agent_id"]]
    assert {"flows", "alerts", "rules", "audit", "members"} <= set(data["household"])
    assert client.get(f"{API}/account/export", headers=user_headers).status_code == 200
    assert client.get(f"{API}/account/export", headers=user_headers).status_code == 429
    assert "data_exported" in actions(client, user_headers)


def test_admin_routes_hidden(client, user_headers):
    for headers in ({}, user_headers):
        assert client.get(f"{API}/admin/households", headers=headers).status_code == 404
        r = client.patch(f"{API}/admin/households/{'0' * 32}", json={}, headers=headers)
        assert r.status_code == 404


def test_admin_cli_and_households(client, db, session_factory, monkeypatch, capsys):
    owner = register_and_login(client, "owner@example.com")
    enroll_agent(client, owner)
    register_and_login(client, "ops@example.com")
    monkeypatch.setattr(admin_cli, "get_sessionmaker", lambda: session_factory)
    assert admin_cli.main(["promote", "nobody@example.com"]) == 1
    assert admin_cli.main(["promote", "OPS@example.com"]) == 0
    assert admin_cli.main([]) == 2
    tok = client.post(
        f"{API}/auth/login", json={"email": "ops@example.com", "password": TEST_PASSWORD}
    ).json()["access_token"]
    ops = {"Authorization": f"Bearer {tok}"}

    rows = client.get(f"{API}/admin/households", params={"q": "OWNER"}, headers=ops).json()
    assert len(rows) == 1 and rows[0]["devices"] == 1 and rows[0]["plan"] == "free"
    assert client.get(f"{API}/admin/households", params={"q": "%"}, headers=ops).json() == []
    oid = rows[0]["owner_id"]
    r = client.patch(f"{API}/admin/households/{oid}", json={"plan": "gold"}, headers=ops)
    assert r.status_code == 422
    r = client.patch(f"{API}/admin/households/{oid}", json={"plan": "family"}, headers=ops)
    assert r.status_code == 200 and r.json()["plan"] == "family"
    assert client.get(f"{API}/usage", headers=owner).json()["plan"] == "family"

    r = client.patch(f"{API}/admin/households/{oid}", json={"disabled": True}, headers=ops)
    assert r.json()["disabled"] is True
    assert client.get(f"{API}/auth/me", headers=owner).status_code == 401
    oid_uuid = db.scalar(select(User.id).where(User.email == "owner@example.com"))
    events = db.scalars(select(AuditEvent.action).where(AuditEvent.owner_id == oid_uuid)).all()
    assert {"plan_changed", "account_disabled"} <= set(events)
    client.patch(f"{API}/admin/households/{oid}", json={"disabled": False}, headers=ops)
    r = client.post(
        f"{API}/auth/login", json={"email": "owner@example.com", "password": TEST_PASSWORD}
    )
    assert r.status_code == 200
