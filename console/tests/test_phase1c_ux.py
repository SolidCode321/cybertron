"""Phase 1c-a: alert kinds, device-scoped rules, agent heartbeat, console-info."""

import json
import socket
import uuid

import pytest
from sqlalchemy import select

from app.api import console_info
from app.detection.engine import DetectionEngine
from app.models import Agent, Alert, Rule, User
from app.worker import process_message
from tests.conftest import enroll_agent, make_flow, register_and_login
from tests.test_ml_engine import fake_bundle
from tests.test_rules_api import _me, _promote, alert_factory  # noqa: F401 - fixture

R = "/api/v1/rules"
HB = "/api/v1/agents/heartbeat"


@pytest.fixture
def tenant2(db):
    """One user with two agents (A and B)."""
    user = User(email="two@example.com", password_hash="x")
    db.add(user)
    db.flush()
    a = Agent(user_id=user.id, name="A", key_hash=uuid.uuid4().hex, key_prefix="ctk_a")
    b = Agent(user_id=user.id, name="B", key_hash=uuid.uuid4().hex, key_prefix="ctk_b")
    db.add_all([a, b])
    db.commit()
    return user, a, b


def _msg(user, agent, flows):
    return {"user_id": str(user.id), "agent_id": str(agent.id), "flows": json.dumps(flows)}


def _bearer(key: str) -> dict:
    return {"Authorization": f"Bearer {key}"}


# ------------------------------------------------------------------ alert kinds
def _scan(vertical: bool, n: int = 25) -> list[dict]:
    base = 1_733_800_000_000
    return [
        make_flow(
            src_ip="10.0.0.66",
            dst_ip="192.168.1.10" if vertical else f"192.168.1.{i + 1}",
            dst_port=1000 + i if vertical else 22,
            flow_start_ms=base + i * 100,
            flow_end_ms=base + i * 100 + 5,
            bidirectional_packets=2,
            bidirectional_bytes=120,
        )
        for i in range(n)
    ]


@pytest.mark.parametrize(("vertical", "kind"), [(True, "port_scan"), (False, "network_sweep")])
def test_kind_scan_heuristics(db, tenant2, vertical, kind):
    user, a, _ = tenant2
    process_message(db, DetectionEngine(), _msg(user, a, _scan(vertical)))
    alerts = db.scalars(select(Alert)).all()
    assert len(alerts) == 1 and alerts[0].kind == kind


def test_kind_deny_rule(db, tenant2):
    user, a, _ = tenant2
    db.add(Rule(user_id=user.id, action="deny", field="dst_port", value="6667"))
    db.add(Rule(user_id=None, action="deny", field="dst_port", value="23"))
    db.commit()
    flows = [make_flow(dst_port=6667), make_flow(dst_port=23, dst_ip="1.2.3.4")]
    process_message(db, DetectionEngine(), _msg(user, a, flows))
    assert [x.kind for x in db.scalars(select(Alert)).all()] == ["flagged_by_rule"] * 2


@pytest.mark.parametrize(
    ("family", "kind"),
    [
        ("PortScan", "port_scan"),
        ("DoS", "dos"),
        ("DDoS", "ddos"),
        ("BruteForce", "brute_force"),
        ("WebAttack", "web_attack"),
        ("Bot", "botnet"),
    ],
)
@pytest.mark.parametrize("p", [0.97, 0.7])  # malicious and suspicious thresholds
def test_kind_ml_families(db, tenant2, family, kind, p):
    user, a, _ = tenant2
    engine = DetectionEngine(models=fake_bundle([[1 - p, p]], classes=("BENIGN", family)))
    process_message(db, engine, _msg(user, a, [make_flow()]))
    alert = db.scalar(select(Alert))
    assert (alert.tier, alert.kind) == ("ml", kind)


def test_kind_anomaly_and_benign_flows(db, tenant2):
    user, a, _ = tenant2
    engine = DetectionEngine(models=fake_bundle(anomaly_score=-2.0))
    assert engine.score(db, user.id, a.id, make_flow()).kind == "unusual_activity"
    process_message(db, engine, _msg(user, a, [make_flow()]))
    assert db.scalar(select(Alert)) is None  # anomaly alert gate: 1 flagged flow, no alert
    process_message(db, engine, _msg(user, a, [make_flow()]))
    assert db.scalar(select(Alert)).kind == "unusual_activity"
    benign = DetectionEngine(models=fake_bundle([[0.99, 0.01, 0.0]]))
    assert benign.score(db, user.id, a.id, make_flow()).kind is None


def test_alerts_api_exposes_kind(client, user_headers, alert_factory, session_factory):  # noqa: F811
    alert_id = alert_factory()
    rows = client.get("/api/v1/alerts", headers=user_headers).json()
    assert rows[0]["kind"] is None  # pre-1c rows
    with session_factory() as s:
        s.get(Alert, alert_id).kind = "botnet"
        s.commit()
    assert client.get("/api/v1/alerts", headers=user_headers).json()[0]["kind"] == "botnet"


# ------------------------------------------------------------------ device-scoped rules
def test_device_rule_does_not_leak_to_other_agent(db, tenant2):
    user, a, b = tenant2
    engine = DetectionEngine()  # shared cache across agents of the same user
    flow = make_flow(dst_ip="198.51.100.7")
    db.add(
        Rule(user_id=user.id, agent_id=a.id, action="deny", field="dst_ip", value=flow["dst_ip"])
    )
    db.commit()
    # Score B first so the per-user cache is populated from B's side.
    assert engine.score(db, user.id, b.id, flow).verdict == "unknown"
    assert engine.score(db, user.id, a.id, flow).verdict == "malicious"
    assert engine.score(db, user.id, b.id, flow).verdict == "unknown"
    # An all-devices rule applies to both.
    db.add(Rule(user_id=user.id, action="deny", field="dst_port", value="8443"))
    db.commit()
    engine.rules.invalidate(user.id)
    other = make_flow(dst_port=8443)
    assert engine.score(db, user.id, a.id, other).verdict == "malicious"
    assert engine.score(db, user.id, b.id, other).verdict == "malicious"


def test_device_allow_only_silences_that_device(db, tenant2):
    user, a, b = tenant2
    engine = DetectionEngine(models=fake_bundle([[0.0, 1.0, 0.0]]))
    flow_dst = make_flow()["dst_ip"]
    db.add(Rule(user_id=user.id, agent_id=a.id, action="allow", field="dst_ip", value=flow_dst))
    db.commit()
    process_message(db, engine, _msg(user, a, [make_flow()]))
    process_message(db, engine, _msg(user, b, [make_flow()]))
    alerts = db.scalars(select(Alert)).all()
    assert [x.agent_id for x in alerts] == [b.id]


def test_rule_agent_fk_cascades():
    (fk,) = Rule.__table__.c.agent_id.foreign_keys
    assert fk.column is Agent.__table__.c.id and fk.ondelete == "CASCADE"
    assert Rule.__table__.c.agent_id.nullable and Rule.__table__.c.agent_id.index


def test_rules_api_agent_id(client, user_headers, agent_creds):
    agent_id = agent_creds["agent_id"]
    body = {"action": "deny", "field": "dst_ip", "value": "203.0.113.9"}
    r = client.post(R, json={**body, "agent_id": agent_id}, headers=user_headers)
    assert r.status_code == 201 and r.json()["agent_id"] == agent_id
    r = client.post(R, json=body, headers=user_headers)
    assert r.status_code == 201 and r.json()["agent_id"] is None
    assert {x["agent_id"] for x in client.get(R, headers=user_headers).json()} == {agent_id, None}

    bob = register_and_login(client, "bob@example.com")
    bob_agent = enroll_agent(client, bob, "bob-pc")["agent_id"]
    for foreign in (bob_agent, str(uuid.uuid4())):
        r = client.post(R, json={**body, "agent_id": foreign}, headers=user_headers)
        assert r.status_code == 404
    r = client.post(R, json={**body, "agent_id": "nope"}, headers=user_headers)
    assert r.status_code == 422


# ------------------------------------------------------------------ promote scope
def test_promote_scope_defaults(client, user_headers, agent_creds, alert_factory):  # noqa: F811
    agent_id = agent_creds["agent_id"]
    deny = _promote(client, user_headers, alert_factory(), action="deny")
    assert deny.status_code == 201 and deny.json()["rule"]["agent_id"] is None
    allow = _promote(client, user_headers, alert_factory(), action="allow")
    assert allow.status_code == 201 and allow.json()["rule"]["agent_id"] == agent_id


def test_promote_scope_explicit_and_conflicts(
    client,
    user_headers,
    agent_creds,
    alert_factory,  # noqa: F811
):
    agent_id = agent_creds["agent_id"]
    a1, a2 = alert_factory(), alert_factory()
    r = _promote(client, user_headers, a1, action="deny", scope="device")
    assert r.status_code == 201 and r.json()["rule"]["agent_id"] == agent_id
    # same rule, same device -> 409; same rule for all devices is a different rule -> 201
    assert _promote(client, user_headers, a2, action="deny", scope="device").status_code == 409
    r = _promote(client, user_headers, a2, action="deny", scope="all")
    assert r.status_code == 201 and r.json()["rule"]["agent_id"] is None
    assert _promote(client, user_headers, a2, action="deny").status_code == 409
    r = _promote(client, user_headers, a1, action="allow", scope="all", field="src_ip")
    assert r.status_code == 201 and r.json()["rule"]["agent_id"] is None
    assert _promote(client, user_headers, a1, action="deny", scope="mine").status_code == 422
    no_name = alert_factory(server_name=None)
    r = _promote(client, user_headers, no_name, action="allow", field="server_name")
    assert r.status_code == 422


def test_promoted_device_allow_scopes_engine(
    client,
    user_headers,
    agent_creds,
    alert_factory,  # noqa: F811
    db,
):
    user_id = _me(client, user_headers)
    a = uuid.UUID(agent_creds["agent_id"])
    b = uuid.UUID(enroll_agent(client, user_headers, "second")["agent_id"])
    engine = DetectionEngine(models=fake_bundle([[0.0, 0.0, 1.0]]))
    assert _promote(client, user_headers, alert_factory(), action="allow").status_code == 201
    flow = make_flow(dst_ip="198.51.100.7")
    on_a, on_b = engine.score(db, user_id, a, flow), engine.score(db, user_id, b, flow)
    # CT3-01: the allow keeps the real verdict on device a but never alerts there.
    assert (on_a.verdict, on_a.allowed, on_a.alert) == ("malicious", True, False)
    assert (on_b.verdict, on_b.allowed, on_b.alert) == ("malicious", False, True)


# ------------------------------------------------------------------ heartbeat
def test_heartbeat_updates_agent(client, user_headers, agent_creds):
    hdr = _bearer(agent_creds["api_key"])
    r = client.post(
        HB,
        json={
            "hostname": "kitchen-pi",
            "os": "Linux",
            "agent_version": "0.3.0",
            "ips": ["192.168.1.20", "2001:DB8::5", "192.168.1.20"],
        },
        headers=hdr,
    )
    assert r.status_code == 200 and r.json() == {"ok": True}
    (agent,) = client.get("/api/v1/agents", headers=user_headers).json()
    assert agent["ips"] == ["192.168.1.20", "2001:db8::5"]
    assert (agent["hostname"], agent["os"], agent["agent_version"]) == (
        "kitchen-pi",
        "Linux",
        "0.3.0",
    )
    assert agent["online"] is True and agent["last_seen_at"]
    # omitted optional fields are kept; ips is replaced
    assert client.post(HB, json={"ips": []}, headers=hdr).status_code == 200
    (agent,) = client.get("/api/v1/agents", headers=user_headers).json()
    assert agent["ips"] == [] and agent["hostname"] == "kitchen-pi"


def test_heartbeat_capture_status(client, user_headers, agent_creds):
    hdr = _bearer(agent_creds["api_key"])
    assert client.get("/api/v1/agents", headers=user_headers).json()[0]["capture"] == {}
    cap = {"flows": "conntable", "exec": "polling", "fix_path": "/opt/x/python3\u202e", "junk": 1}
    assert client.post(HB, json={"ips": [], "capture": cap}, headers=hdr).status_code == 200
    (agent,) = client.get("/api/v1/agents", headers=user_headers).json()
    want = {"flows": "conntable", "exec": "polling", "fix_path": "/opt/x/python3"}
    assert agent["capture"] == want
    assert client.post(HB, json={"ips": []}, headers=hdr).status_code == 200  # omitted: kept
    (agent,) = client.get("/api/v1/agents", headers=user_headers).json()
    assert agent["capture"]["flows"] == "conntable"
    big = {"ips": [], "capture": {"fix_path": "x" * 513}}
    assert client.post(HB, json=big, headers=hdr).status_code == 422


def test_agents_ips_empty_when_unknown(client, user_headers, agent_creds):
    assert client.get("/api/v1/agents", headers=user_headers).json()[0]["ips"] == []


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"ips": ["not-an-ip"]},
        {"ips": ["300.1.1.1"]},
        {"ips": ["10.0.0.0/8"]},
        {"ips": [42]},
        {"ips": "10.0.0.1"},
        {"ips": [f"10.0.0.{i}" for i in range(33)]},
        {"ips": [], "hostname": "x" * 256},
    ],
)
def test_heartbeat_validation(client, agent_creds, body):
    r = client.post(HB, json=body, headers=_bearer(agent_creds["api_key"]))
    assert r.status_code == 422, r.text


def test_heartbeat_accepts_32_ips(client, agent_creds):
    ips = [f"10.0.0.{i}" for i in range(32)]
    r = client.post(HB, json={"ips": ips}, headers=_bearer(agent_creds["api_key"]))
    assert r.status_code == 200


def test_heartbeat_auth(client, user_headers, agent_creds):
    body = {"ips": ["10.0.0.1"]}
    assert client.post(HB, json=body).status_code == 401
    assert client.post(HB, json=body, headers=user_headers).status_code == 401  # JWT != key
    assert client.post(HB, json=body, headers=_bearer("ctk_bogus")).status_code == 401
    agent_id = agent_creds["agent_id"]
    assert client.delete(f"/api/v1/agents/{agent_id}", headers=user_headers).status_code == 204
    r = client.post(HB, json=body, headers=_bearer(agent_creds["api_key"]))
    assert r.status_code == 401


# ------------------------------------------------------------------ console-info
@pytest.fixture
def resolver(monkeypatch):
    console_info.clear_cache()
    calls: list[str] = []
    answers: dict[str, list] = {}

    def fake_getaddrinfo(host, *_a, **_kw):
        calls.append(host)
        if host not in answers:
            raise socket.gaierror("no such host")
        return [(None, None, None, "", (ip, 0)) for ip in answers[host]]

    monkeypatch.setattr(console_info.socket, "getaddrinfo", fake_getaddrinfo)
    yield calls, answers
    console_info.clear_cache()


def test_console_info_resolves_and_caches(client, user_headers, resolver, monkeypatch):
    calls, answers = resolver
    answers["console.test"] = ["2001:db8::1", "3.106.46.241", "3.106.46.241", "fe80::1%eth0"]
    r = client.get("/api/v1/console-info", headers=user_headers)
    assert r.status_code == 200
    assert r.json() == {
        "public_url": "https://console.test",
        "public_ips": ["3.106.46.241", "2001:db8::1", "fe80::1"],
    }
    client.get("/api/v1/console-info", headers=user_headers)
    assert calls == ["console.test"]  # cached
    # expiry after 5 min
    t = [1000.0]
    monkeypatch.setattr(console_info.time, "monotonic", lambda: t[0])
    console_info.clear_cache()
    console_info.public_ips("https://console.test")
    t[0] += console_info.CACHE_TTL_S + 1
    console_info.public_ips("https://console.test")
    assert len(calls) == 3


def test_console_info_failure_and_ip_literal(client, user_headers, resolver):
    calls, _ = resolver
    assert console_info.public_ips("https://nowhere.test") == []
    assert console_info.public_ips("http://203.0.113.4:8080/") == ["203.0.113.4"]
    assert console_info.public_ips("https://[2001:db8::7]/") == ["2001:db8::7"]
    assert console_info.public_ips("") == []
    assert calls == ["nowhere.test"]  # literals never hit DNS
    assert client.get("/api/v1/console-info").status_code == 401
