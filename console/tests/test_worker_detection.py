import json
import uuid

import pytest
from sqlalchemy import func, select

from app.detection.engine import DetectionEngine, PortScanDetector
from app.models import Agent, Alert, Flow, Rule, User
from app.worker import process_message
from tests.conftest import make_flow


@pytest.fixture
def tenant(db):
    user = User(email="t@example.com", password_hash="x")
    db.add(user)
    db.flush()
    agent = Agent(user_id=user.id, name="a", key_hash=uuid.uuid4().hex, key_prefix="ctk_x")
    db.add(agent)
    db.commit()
    return user, agent


def _msg(user, agent, flows):
    return {"user_id": str(user.id), "agent_id": str(agent.id), "flows": json.dumps(flows)}


def test_process_message_inserts_flows(db, tenant):
    user, agent = tenant
    engine = DetectionEngine()
    result = process_message(db, engine, _msg(user, agent, [make_flow(), make_flow(dst_port=80)]))
    assert result == {"flows": 2, "alerts": 0}
    flows = db.scalars(select(Flow)).all()
    assert len(flows) == 2
    assert all(f.verdict == "unknown" and f.confidence == 0.0 for f in flows)
    assert flows[0].features == {"bidirectional_mean_ps": 350.0}
    assert flows[0].server_name == "example.com"


def test_vertical_port_scan_creates_exactly_one_alert(db, tenant):
    user, agent = tenant
    engine = DetectionEngine()
    base = 1_733_800_000_000
    scan = [
        make_flow(
            src_ip="10.0.0.66",
            dst_ip="192.168.1.10",
            dst_port=1000 + i,
            flow_start_ms=base + i * 100,
            flow_end_ms=base + i * 100 + 5,
            bidirectional_packets=2,
            bidirectional_bytes=120,
        )
        for i in range(25)
    ]
    # split across two stream messages to make sure window state persists
    process_message(db, engine, _msg(user, agent, scan[:10]))
    result = process_message(db, engine, _msg(user, agent, scan[10:]))
    assert result["flows"] == 15
    alerts = db.scalars(select(Alert)).all()
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.verdict, a.severity, a.tier, a.status) == ("suspicious", "medium", "rules", "open")
    assert "vertical" in a.reason and a.src_ip == "10.0.0.66"
    suspicious = db.scalar(
        select(func.count()).select_from(Flow).where(Flow.verdict == "suspicious")
    )
    assert suspicious == 5  # ports 21..25 are all labelled, but only one alert is raised


def test_alert_names_the_program_and_keeps_every_flow(db, tenant):
    # Naming the program crashed the worker, which then set aside the whole batch (flows too).
    user, agent = tenant
    proc = {"pid": 7, "name": "sshd.exe", "exe": "C:/sshd.exe"}
    scan = [
        make_flow(src_ip="10.0.0.66", dst_ip="192.168.1.10", dst_port=1000 + i, process=proc)
        for i in range(25)
    ]
    assert process_message(db, DetectionEngine(), _msg(user, agent, scan))["flows"] == 25
    assert db.scalars(select(Alert)).one().reason.endswith("(program: sshd.exe)")


@pytest.mark.parametrize(
    ("kw", "is_scan"),
    [
        ({"requested_server_name": "a.example"}, False),  # spare browser connections (macOS)
        ({"capture": "conntable"}, False),  # browsing, seen without packet capture (Windows)
        ({}, True),  # raw addresses on the wire: a sweep
        ({"capture": "conntable", "dst_port": 445}, True),  # a worm on Windows
        ({"capture": "conntable", "net": "192.168.1"}, True),  # looking round the home network
        ({"requested_server_name": "nas.lan", "net": "192.168.1"}, True),
    ],
)
def test_browsing_is_not_a_horizontal_scan(kw, is_scan):
    det, agent = PortScanDetector(), uuid.uuid4()
    kw = dict(kw)
    net = kw.pop("net", "93.184.216")
    base = {"requested_server_name": None, "dst_port": 443, "bidirectional_packets": 2}
    hits = [
        det.observe(agent, make_flow(**(base | kw | {"dst_ip": f"{net}.{i}"})), now=1_000.0 + i)
        for i in range(1, 41)
    ]
    assert any(hits) is is_scan


def test_horizontal_scan_and_window_expiry():
    det = PortScanDetector()
    agent = uuid.uuid4()
    base = 1_733_800_000_000
    # 25 hosts, but received 5 s apart: never more than 13 within 60 s -> no detection
    slow = [
        det.observe(
            agent,
            make_flow(
                dst_ip=f"10.1.0.{i}",
                dst_port=22,
                bidirectional_packets=2,
                flow_start_ms=base + i * 5000,
            ),
            now=1_000.0 + i * 5,
        )
        for i in range(25)
    ]
    assert all(v is None for v in slow)
    fast = [
        det.observe(
            agent,
            make_flow(
                dst_ip=f"10.2.0.{i}",
                dst_port=23,
                bidirectional_packets=2,
                flow_start_ms=base + 500_000 + i,
            ),
            now=1_500.0 + i * 0.001,
        )
        for i in range(25)
    ]
    hits = [v for v in fast if v is not None]
    assert len(hits) == 5 and "horizontal" in hits[0].reason
    assert [v.alert for v in hits] == [True, False, False, False, False]


def test_deny_and_allow_rule_precedence(db, tenant):
    user, agent = tenant
    db.add_all(
        [
            Rule(
                user_id=None,
                action="deny",
                field="dst_ip",
                value="203.0.113.0/24",
                reason="global bad net",
            ),
            Rule(
                user_id=user.id,
                action="allow",
                field="dst_ip",
                value="203.0.113.5",
                reason="my NAS",
            ),
            Rule(user_id=user.id, action="deny", field="server_name", value="*.evil.test"),
            # another tenant's allow must not apply to this user
            Rule(user_id=None, action="deny", field="dst_port", value="4444"),
        ]
    )
    other = User(email="o@example.com", password_hash="x")
    db.add(other)
    db.flush()
    db.add(Rule(user_id=other.id, action="allow", field="dst_port", value="4444"))
    db.commit()

    engine = DetectionEngine()
    score = lambda **kw: engine.score(db, user.id, agent.id, make_flow(**kw))  # noqa: E731

    v = score(dst_ip="203.0.113.9")
    assert (v.verdict, v.confidence, v.tier) == ("malicious", 1.0, "rules")
    assert "global deny" in v.reason
    # Round 3 (CT3-01): deny beats allow - a user allow can't silence a deny-listed address.
    v = score(dst_ip="203.0.113.5")
    assert v.verdict == "malicious" and "global deny" in v.reason and not v.allowed
    assert score(requested_server_name="c2.evil.test").verdict == "malicious"
    assert score(dst_port=4444).verdict == "malicious"
    assert score(dst_ip="8.8.8.8").verdict == "unknown"
    # another tenant's rules never apply here; dst_port allows are refused by the API and
    # ignored by the engine, so the global deny stands for the other tenant too.
    assert engine.score(db, other.id, agent.id, make_flow(dst_port=4444)).verdict == "malicious"

    result = process_message(
        db,
        engine,
        _msg(user, agent, [make_flow(dst_ip="203.0.113.9"), make_flow(dst_ip="203.0.113.5")]),
    )
    assert result == {"flows": 2, "alerts": 2}
    alert = db.scalars(select(Alert)).first()
    assert alert.severity == "high" and alert.verdict == "malicious" and alert.flow_id is not None


def test_rule_cache_ttl(db, tenant):
    user, agent = tenant
    clock = [0.0]
    engine = DetectionEngine()
    engine.rules._clock = lambda: clock[0]
    assert engine.score(db, user.id, agent.id, make_flow(dst_port=6667)).verdict == "unknown"
    db.add(Rule(user_id=user.id, action="deny", field="dst_port", value="6667"))
    db.commit()
    assert engine.score(db, user.id, agent.id, make_flow(dst_port=6667)).verdict == "unknown"
    clock[0] = 31.0
    assert engine.score(db, user.id, agent.id, make_flow(dst_port=6667)).verdict == "malicious"


def test_malformed_message_is_dropped(db, tenant):
    user, agent = tenant
    engine = DetectionEngine()
    assert process_message(db, engine, {"user_id": "nope"}) == {"flows": 0, "alerts": 0}
    msg = _msg(user, agent, [{"src_ip": "1.2.3.4"}, make_flow()])
    assert process_message(db, engine, msg) == {"flows": 1, "alerts": 0, "skipped": 1}
    foreign = {"user_id": str(uuid.uuid4()), "agent_id": str(agent.id), "flows": "[]"}
    assert process_message(db, engine, foreign) == {"flows": 0, "alerts": 0}


def test_end_to_end_api_to_worker(
    client, user_headers, agent_creds, redis_client, settings, session_factory
):
    """Ingest via API -> stream -> Worker.handle -> flows/alerts visible via API."""
    from app.worker import Worker

    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    flows = [make_flow(dst_ip="203.0.113.66")]
    assert (
        client.post("/api/v1/ingest/batch", json={"flows": flows}, headers=key).status_code == 202
    )
    with session_factory() as s:
        s.add(Rule(user_id=None, action="deny", field="dst_ip", value="203.0.113.66"))
        s.commit()

    worker = Worker(redis_client, DetectionEngine(), "test-consumer")
    worker.sessions = session_factory
    worker.ensure_group()
    worker.ensure_group()  # BUSYGROUP is tolerated
    resp = redis_client.xreadgroup(
        settings.consumer_group, "test-consumer", {settings.flow_stream: ">"}, count=10
    )
    worker.handle(resp[0][1])
    assert redis_client.xpending(settings.flow_stream, settings.consumer_group)["pending"] == 0

    got = client.get("/api/v1/flows", headers=user_headers).json()
    assert len(got) == 1 and got[0]["verdict"] == "malicious"
    alerts = client.get("/api/v1/alerts?status=open", headers=user_headers).json()
    assert len(alerts) == 1 and alerts[0]["severity"] == "high"
    stats = client.get("/api/v1/stats", headers=user_headers).json()
    assert stats == {"agents": 1, "agents_online": 1, "flows_24h": 1, "alerts_open": 1}
