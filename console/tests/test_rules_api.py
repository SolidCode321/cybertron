"""Phase 1b: rules CRUD, alert promotion (feedback loop) and GET /model."""

import uuid

import pytest

from app.detection.engine import DetectionEngine
from app.detection.models import ModelBundle, get_model_bundle, load_models
from app.main import app
from app.models import Alert, Flow, Rule
from tests.conftest import enroll_agent, make_flow, register_and_login
from tests.ml_fixtures import build_artifacts

R = "/api/v1/rules"
RULE_KEYS = ("id", "action", "field", "value", "reason", "source", "enabled", "created_at")
RULE_KEYS += ("global", "agent_id")


def _me(client, headers) -> uuid.UUID:
    return uuid.UUID(client.get("/api/v1/auth/me", headers=headers).json()["id"])


# ------------------------------------------------------------------ CRUD + validation
@pytest.mark.parametrize(
    ("field", "value", "stored"),
    [
        ("dst_ip", "203.0.113.5", "203.0.113.5"),
        ("src_ip", "10.0.0.0/8", "10.0.0.0/8"),
        ("dst_ip", "10.1.2.3/16", "10.1.0.0/16"),
        ("dst_ip", "2001:DB8::1", "2001:db8::1"),
        ("dst_port", 4444, "4444"),
        ("dst_port", "0", "0"),
        ("server_name", "Evil.Example.COM.", "evil.example.com"),
        ("server_name", "*.Tracker.test", "*.tracker.test"),
    ],
)
def test_create_rule_normalises_value(client, user_headers, field, value, stored):
    r = client.post(
        R, json={"action": "deny", "field": field, "value": value}, headers=user_headers
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["value"] == stored and body["field"] == field
    assert body["source"] == "manual" and body["enabled"] is True and body["global"] is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("dst_ip", "not-an-ip"),
        ("dst_ip", "300.1.1.1"),
        ("src_ip", "10.0.0.0/33"),
        ("dst_port", 70000),
        ("dst_port", -1),
        ("dst_port", "http"),
        ("dst_port", True),
        ("server_name", "bad_domain!.com"),
        ("server_name", "*."),
        ("server_name", "a..b"),
        ("server_name", ""),
        ("protocol", "6"),
    ],
)
def test_create_rule_rejects_invalid(client, user_headers, field, value):
    r = client.post(
        R, json={"action": "deny", "field": field, "value": value}, headers=user_headers
    )
    assert r.status_code == 422, r.text
    bad_action = {"action": "block", "field": "dst_ip", "value": "1.2.3.4"}
    r = client.post(R, json=bad_action, headers=user_headers)
    assert r.status_code == 422


def test_rules_list_patch_delete_and_tenant_isolation(client, user_headers, session_factory):
    with session_factory() as s:
        s.add(Rule(user_id=None, action="deny", field="dst_port", value="23", reason="telnet"))
        s.commit()
        global_id = s.query(Rule.id).scalar()
    mine = client.post(
        R, json={"action": "allow", "field": "dst_ip", "value": "192.168.1.5"}, headers=user_headers
    ).json()
    bob = register_and_login(client, "bob@example.com")
    bobs = client.post(
        R, json={"action": "deny", "field": "dst_ip", "value": "1.1.1.1"}, headers=bob
    ).json()

    listed = client.get(R, headers=user_headers).json()
    assert {r["id"] for r in listed} == {mine["id"], str(global_id)}
    assert {r["id"]: r["global"] for r in listed} == {mine["id"]: False, str(global_id): True}
    assert set(listed[0]) == set(RULE_KEYS)

    r = client.patch(f"{R}/{mine['id']}", json={"enabled": False}, headers=user_headers)
    assert r.status_code == 200 and r.json()["enabled"] is False
    for rid in (str(global_id), bobs["id"], str(uuid.uuid4())):
        r = client.patch(f"{R}/{rid}", json={"enabled": False}, headers=user_headers)
        assert r.status_code == 404
        assert client.delete(f"{R}/{rid}", headers=user_headers).status_code == 404
    assert client.delete(f"{R}/{mine['id']}", headers=user_headers).status_code == 204
    assert [r["id"] for r in client.get(R, headers=user_headers).json()] == [str(global_id)]
    assert len(client.get(R, headers=bob).json()) == 2  # bob's own + global
    assert client.get(R).status_code == 401


def test_manual_rule_takes_effect_immediately(client, user_headers, agent_creds, db):
    user_id = _me(client, user_headers)
    agent_id = uuid.UUID(agent_creds["agent_id"])
    engine = DetectionEngine()  # rule cache TTL 30 s
    flow = make_flow(dst_port=6667)
    assert engine.score(db, user_id, agent_id, flow).verdict == "unknown"  # caches "no rules"
    rule = client.post(
        R, json={"action": "deny", "field": "dst_port", "value": 6667}, headers=user_headers
    ).json()
    assert engine.score(db, user_id, agent_id, flow).verdict == "malicious"
    client.patch(f"{R}/{rule['id']}", json={"enabled": False}, headers=user_headers)
    assert engine.score(db, user_id, agent_id, flow).verdict == "unknown"


# ------------------------------------------------------------------ promote
@pytest.fixture
def alert_factory(client, user_headers, agent_creds, session_factory):
    user_id = _me(client, user_headers)
    agent_id = uuid.UUID(agent_creds["agent_id"])

    def make(owner=user_id, agent=agent_id, server_name="c2.evil.test", **kw):
        with session_factory() as s:
            flow = Flow(
                user_id=owner,
                agent_id=agent,
                flow_start=make_flow_dt(),
                flow_end=make_flow_dt(),
                src_ip=kw.get("src_ip", "192.168.1.10"),
                src_port=5000,
                dst_ip=kw.get("dst_ip") or "0.0.0.0",
                dst_port=443,
                protocol=6,
                packets=2,
                bytes=100,
                server_name=server_name,
                verdict="malicious",
                confidence=0.97,
                tier="ml",
            )
            s.add(flow)
            s.flush()
            alert = Alert(
                user_id=owner,
                agent_id=agent,
                flow_id=flow.id,
                severity="high",
                verdict="malicious",
                confidence=0.97,
                tier="ml",
                reason="ML: Bot (p=0.97)",
                src_ip=kw.get("src_ip", "192.168.1.10"),
                dst_ip=kw.get("dst_ip", "198.51.100.7"),
                dst_port=443,
                status="open",
            )
            s.add(alert)
            s.commit()
            return alert.id

    return make


def make_flow_dt():
    from datetime import UTC, datetime

    return datetime(2026, 12, 10, tzinfo=UTC)


def _promote(client, headers, alert_id, **body):
    return client.post(f"/api/v1/alerts/{alert_id}/promote", json=body, headers=headers)


def test_promote_deny_makes_next_flow_malicious(
    client, user_headers, agent_creds, alert_factory, db
):
    user_id = _me(client, user_headers)
    agent_id = uuid.UUID(agent_creds["agent_id"])
    engine = DetectionEngine()
    flow = make_flow(dst_ip="198.51.100.7")
    assert engine.score(db, user_id, agent_id, flow).verdict == "unknown"

    alert_id = alert_factory()
    r = _promote(client, user_headers, alert_id, action="deny")
    assert r.status_code == 201, r.text
    body = r.json()
    assert set(body) == {"rule", "alert"}
    rule, alert = body["rule"], body["alert"]
    assert {k: rule[k] for k in ("action", "field", "value", "source", "enabled", "global")} == {
        "action": "deny",
        "field": "dst_ip",
        "value": "198.51.100.7",
        "source": "promoted",
        "enabled": True,
        "global": False,
    }
    assert rule["reason"] == f"Promoted from alert {alert_id}: ML: Bot (p=0.97)"
    assert alert["id"] == str(alert_id) and alert["status"] == "resolved"

    v = engine.score(db, user_id, agent_id, flow)  # no 30 s wait in this process
    assert (v.verdict, v.tier) == ("malicious", "rules") and "Promoted from alert" in v.reason

    assert _promote(client, user_headers, alert_id, action="deny").status_code == 409
    listed = client.get(R, headers=user_headers).json()
    assert [r["source"] for r in listed] == ["promoted"]


def test_promote_allow_marks_false_positive_and_flow_benign(
    client, user_headers, agent_creds, alert_factory, db
):
    user_id = _me(client, user_headers)
    agent_id = uuid.UUID(agent_creds["agent_id"])
    alert_id = alert_factory()
    r = _promote(client, user_headers, alert_id, action="allow", field="server_name")
    assert r.status_code == 201, r.text
    assert r.json()["rule"]["value"] == "c2.evil.test"
    assert r.json()["alert"]["status"] == "false_positive"
    # The allow rule silences the alert but no longer hides the ML verdict (CT3-01).
    from tests.test_ml_engine import fake_bundle

    engine = DetectionEngine(models=fake_bundle([[0.0, 0.0, 1.0]]))
    v = engine.score(db, user_id, agent_id, make_flow(requested_server_name="c2.evil.test"))
    assert (v.verdict, v.tier, v.allowed, v.alert) == ("malicious", "ml", True, False)
    assert client.get("/api/v1/alerts?status=false_positive", headers=user_headers).json()


def test_promote_errors(client, user_headers, alert_factory):
    bob = register_and_login(client, "bob@example.com")
    bob_agent = enroll_agent(client, bob, "bob-pc")
    bob_alert = alert_factory(owner=_me(client, bob), agent=uuid.UUID(bob_agent["agent_id"]))
    assert _promote(client, user_headers, bob_alert, action="deny").status_code == 404
    assert _promote(client, user_headers, uuid.uuid4(), action="deny").status_code == 404

    no_dst = alert_factory(dst_ip=None, server_name=None)
    assert _promote(client, user_headers, no_dst, action="deny").status_code == 422
    r = _promote(client, user_headers, no_dst, action="deny", field="server_name")
    assert r.status_code == 422
    ok = alert_factory()
    assert _promote(client, user_headers, ok, action="deny", field="dst_port").status_code == 422
    assert _promote(client, user_headers, ok, action="nuke").status_code == 422
    r = _promote(client, user_headers, ok, action="deny", field="src_ip")
    assert r.status_code == 201 and r.json()["rule"]["value"] == "192.168.1.10"
    # an identical *disabled* rule does not block a new promotion
    rid = r.json()["rule"]["id"]
    client.patch(f"{R}/{rid}", json={"enabled": False}, headers=user_headers)
    assert _promote(client, user_headers, ok, action="deny", field="src_ip").status_code == 201


# ------------------------------------------------------------------ GET /model
def test_model_endpoint_unloaded_and_loaded(client, user_headers, tmp_path):
    assert client.get("/api/v1/model").status_code == 401
    app.dependency_overrides[get_model_bundle] = lambda: ModelBundle()
    assert client.get("/api/v1/model", headers=user_headers).json() == {
        "loaded": False,
        "tiers": {"ml": False, "anomaly": False},
    }
    bundle = load_models(build_artifacts(tmp_path / "m"))
    app.dependency_overrides[get_model_bundle] = lambda: bundle
    body = client.get("/api/v1/model", headers=user_headers).json()
    assert body["loaded"] is True and body["model_version"] == "test-1"
    assert body["classifier"] == "random_forest"
    assert body["classes"] == ["BENIGN", "DoS", "PortScan"]
    assert set(body["thresholds"]) == {"malicious", "suspicious", "anomaly_score"}
    assert body["metrics"] == {"macro_f1": 1.0} and body["trained_at"]


def test_flows_expose_tier(client, user_headers, alert_factory):
    alert_factory()
    flows = client.get("/api/v1/flows", headers=user_headers).json()
    assert flows[0]["tier"] == "ml"
