"""Round-3 security regressions (docs/security/round-3.md).

* CT3-01 - broad allow rules blinded every detection tier: allow rules are now limited to a
  single computer / small network / one site, deny beats allow, and an allow rule only
  suppresses the alert (the flow keeps its real verdict, ``allowed_by_rule`` is set).
* CT3-02 - line/paragraph separators and zero-width characters slipped past the name filter.
* CT3-03 - Redis had no memory ceiling: compose sets ``--maxmemory`` + ``noeviction``, ingest
  maps Redis OOM to 503 (agent retries) and the worker deletes processed stream entries.
"""

import uuid
from pathlib import Path

import pytest
import redis
from sqlalchemy import select

from app.detection.engine import DetectionEngine
from app.models import Alert, Flow, Rule
from app.schemas import allow_rule_too_broad, has_unsafe, strip_unsafe
from app.worker import process_message
from tests.conftest import make_flow
from tests.test_ml_engine import _msg, fake_bundle, tenant  # noqa: F401 - fixture
from tests.test_rules_api import _me, _promote, alert_factory  # noqa: F401 - fixture

API = "/api/v1"
R = f"{API}/rules"


# =================================================================== CT3-01 (a) validation
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("src_ip", "0.0.0.0/0"),
        ("dst_ip", "::/0"),
        ("dst_ip", "10.0.0.0/8"),
        ("src_ip", "192.168.0.0/16"),
        ("dst_ip", "192.168.1.0/23"),
        ("dst_ip", "2001:db8::/48"),
        ("dst_port", 443),
        ("dst_port", "0"),
        ("server_name", "*.com"),
        ("server_name", "*.co.uk"),
    ],
)
def test_broad_allow_rule_rejected(client, user_headers, field, value):
    r = client.post(
        R, json={"action": "allow", "field": field, "value": value}, headers=user_headers
    )
    assert r.status_code == 422, r.text
    assert r.json() == {"detail": "rule_too_broad"}
    assert client.get(R, headers=user_headers).json() == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("dst_ip", "192.168.1.0/24"),
        ("dst_ip", "203.0.113.5"),
        ("src_ip", "2001:db8:1:2::/64"),
        ("dst_ip", "2001:db8::1"),
        ("server_name", "*.example.com"),
        ("server_name", "*.example.co.uk"),
        ("server_name", "printer.local"),
    ],
)
def test_narrow_allow_rule_accepted(client, user_headers, field, value):
    r = client.post(
        R, json={"action": "allow", "field": field, "value": value}, headers=user_headers
    )
    assert r.status_code == 201, r.text


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("dst_ip", "10.0.0.0/8"),
        ("dst_ip", "0.0.0.0/0"),
        ("dst_port", 23),
        ("server_name", "*.zip"),
    ],
)
def test_broad_deny_rule_still_allowed(client, user_headers, field, value):
    r = client.post(
        R, json={"action": "deny", "field": field, "value": value}, headers=user_headers
    )
    assert r.status_code == 201, r.text


def test_breadth_helper_matches_api():
    assert allow_rule_too_broad("dst_ip", "1.2.3.0/24") is False
    assert allow_rule_too_broad("dst_ip", "1.2.0.0/23") is True
    assert allow_rule_too_broad("dst_ip", "1.2.3.4") is False
    assert allow_rule_too_broad("src_ip", "fe80::/63") is True
    assert allow_rule_too_broad("server_name", "*") is True
    assert allow_rule_too_broad("server_name", "example.com") is False


def test_promote_allow_too_broad_rejected(client, user_headers, alert_factory):  # noqa: F811
    # An alert whose address is a whole network (e.g. written by an older/foreign component)
    # must not become an all-silencing allow rule through promote.
    broad = alert_factory(src_ip="10.0.0.0/8", dst_ip="0.0.0.0/0")
    for field in ("src_ip", "dst_ip"):
        r = _promote(client, user_headers, broad, action="allow", field=field, scope="all")
        assert r.status_code == 422, r.text
        assert r.json() == {"detail": "rule_too_broad"}
    # deny may stay broad
    r = _promote(client, user_headers, broad, action="deny", field="dst_ip")
    assert r.status_code == 201, r.text
    assert [x["action"] for x in client.get(R, headers=user_headers).json()] == ["deny"]


# =================================================================== CT3-01 (b) semantics
def test_red_team_poc_deny_beats_broad_allow(db, tenant):  # noqa: F811
    """The round-3 PoC: deny 9.9.9.9 + allow src 0.0.0.0/0 used to score the flow benign."""
    user, agent = tenant
    db.add_all(
        [
            Rule(user_id=user.id, action="deny", field="dst_ip", value="9.9.9.9"),
            # stored directly, as if created before the API guardrail existed
            Rule(user_id=user.id, action="allow", field="src_ip", value="0.0.0.0/0"),
        ]
    )
    db.commit()
    flow = make_flow(src_ip="1.2.3.4", dst_ip="9.9.9.9")
    result = process_message(db, DetectionEngine(), _msg(user, agent, [flow]))
    assert result == {"flows": 1, "alerts": 1}
    row = db.scalar(select(Flow))
    assert (row.verdict, row.tier, row.allowed_by_rule) == ("malicious", "rules", False)


def test_allowed_flow_to_deny_listed_ip_still_alerts(db, tenant):  # noqa: F811
    user, agent = tenant
    db.add_all(
        [
            Rule(user_id=None, action="deny", field="dst_ip", value="203.0.113.66"),
            Rule(user_id=user.id, action="allow", field="dst_ip", value="203.0.113.66"),
            Rule(user_id=user.id, action="allow", field="src_ip", value="192.168.1.10"),
        ]
    )
    db.commit()
    result = process_message(
        db, DetectionEngine(), _msg(user, agent, [make_flow(dst_ip="203.0.113.66")])
    )
    assert result == {"flows": 1, "alerts": 1}
    alert = db.scalar(select(Alert))
    assert alert.verdict == "malicious" and "global deny" in alert.reason


def test_legacy_broad_allow_ignored_by_engine(db, tenant):  # noqa: F811
    user, agent = tenant
    db.add(Rule(user_id=user.id, action="allow", field="dst_ip", value="::/0"))
    db.add(Rule(user_id=user.id, action="allow", field="dst_port", value="443"))
    db.commit()
    engine = DetectionEngine(models=fake_bundle([[0.0, 1.0, 0.0]]))
    v = engine.score(db, user.id, agent.id, make_flow())
    assert (v.verdict, v.allowed, v.alert) == ("malicious", False, True)


@pytest.mark.parametrize(
    ("rows", "anomaly", "verdict", "tier"),
    [
        ([[0.0, 1.0, 0.0]], None, "malicious", "ml"),  # Tier 2 is sure it's DoS
        ([[0.5, 0.25, 0.25]], -9.0, "suspicious", "anomaly"),  # Tier 3 flags it
        ([[1.0, 0.0, 0.0]], None, "benign", "ml"),
    ],
)
def test_allowed_flow_keeps_real_verdict_but_no_alert(db, tenant, rows, anomaly, verdict, tier):  # noqa: F811
    user, agent = tenant
    db.add(Rule(user_id=user.id, action="allow", field="dst_ip", value="93.184.216.34"))
    db.commit()
    engine = DetectionEngine(models=fake_bundle(rows, anomaly_score=anomaly))
    result = process_message(db, engine, _msg(user, agent, [make_flow(), make_flow()]))
    assert result == {"flows": 2, "alerts": 0}
    flows = db.scalars(select(Flow)).all()
    assert {(f.verdict, f.tier, f.allowed_by_rule) for f in flows} == {(verdict, tier, True)}
    assert engine.model_tiers.bundle.classifier.calls  # the models really ran


def test_allowed_flow_still_seen_by_scan_heuristic(db, tenant):  # noqa: F811
    user, agent = tenant
    db.add(Rule(user_id=user.id, action="allow", field="src_ip", value="192.168.1.10"))
    db.commit()
    engine = DetectionEngine()
    flows = [make_flow(dst_port=1000 + i, flow_start_ms=1_733_800_000_000 + i) for i in range(30)]
    verdicts = engine.score_batch(db, user.id, agent.id, flows)
    scans = [v for v in verdicts if v.tier == "rules" and v.kind == "port_scan"]
    assert scans and all(v.allowed and not v.alert for v in scans)


def test_removing_the_allow_rule_restores_alerts(db, tenant):  # noqa: F811
    user, agent = tenant
    rule = Rule(user_id=user.id, action="allow", field="dst_ip", value="93.184.216.34")
    db.add(rule)
    db.commit()
    engine = DetectionEngine(models=fake_bundle([[0.0, 1.0, 0.0]]))
    assert process_message(db, engine, _msg(user, agent, [make_flow()]))["alerts"] == 0
    db.delete(rule)
    db.commit()
    engine.rules.invalidate(user.id)
    # the suppressed flow did not occupy the aggregation window
    assert process_message(db, engine, _msg(user, agent, [make_flow()]))["alerts"] == 1


def test_flows_api_exposes_allowed_by_rule(client, user_headers, agent_creds, session_factory):
    user_id = _me(client, user_headers)
    with session_factory() as s:
        from datetime import UTC, datetime

        now = datetime.now(UTC)
        for allowed in (True, False):
            s.add(
                Flow(
                    user_id=user_id,
                    agent_id=uuid.UUID(agent_creds["agent_id"]),
                    flow_start=now,
                    flow_end=now,
                    src_ip="192.168.1.10",
                    src_port=1,
                    dst_ip="93.184.216.34",
                    dst_port=443,
                    protocol=6,
                    packets=1,
                    bytes=1,
                    verdict="suspicious",
                    allowed_by_rule=allowed,
                )
            )
        s.commit()
    got = client.get(f"{API}/flows", headers=user_headers).json()
    assert sorted(f["allowed_by_rule"] for f in got) == [False, True]


# =================================================================== CT3-02
def _token(client, headers):
    r = client.post(f"{API}/agents/enrollment-tokens", json={}, headers=headers)
    return r.json()["token"]


INVISIBLE = [
    " ",  # LINE SEPARATOR (Zl)
    " ",  # PARAGRAPH SEPARATOR (Zp)
    "​",  # ZERO WIDTH SPACE (Cf)
    "‌",  # ZERO WIDTH NON-JOINER
    "‍",  # ZERO WIDTH JOINER between letters
    "⁠",  # WORD JOINER
    "﻿",  # BOM / ZWNBSP
    "­",  # SOFT HYPHEN (Cf)
    "\U000e0041",  # TAG LATIN CAPITAL LETTER A (Cf)
]


@pytest.mark.parametrize("ch", INVISIBLE)
def test_invisible_chars_rejected_in_device_name(client, user_headers, ch):
    body = {"token": _token(client, user_headers), "name": f"A{ch}B"}
    r = client.post(f"{API}/agents/enroll", json=body)
    assert r.status_code == 422, r.text


@pytest.mark.parametrize("ch", [" ", "​", "﻿"])
def test_invisible_chars_rejected_in_rule_reason_and_email(client, user_headers, ch):
    body = {"action": "deny", "field": "dst_port", "value": 23, "reason": f"old{ch}telnet"}
    assert client.post(R, json=body, headers=user_headers).status_code == 422
    body = {"email": f"x{ch}y@example.com", "password": "Tr0ub4dor-cyber-2026"}
    assert client.post(f"{API}/auth/register", json=body).status_code == 422


@pytest.mark.parametrize(
    "name",
    [
        "Family iPad \U0001f468‍\U0001f469‍\U0001f467",  # ZWJ family
        "\U0001f469\U0001f3fd‍\U0001f4bb laptop",  # skin tone + ZWJ + laptop
        "❤️‍\U0001f525 tablet",  # heart (VS16) + ZWJ + fire
        "Café laptop",
        "ノートPC",
    ],
)
def test_legit_names_including_zwj_emoji_accepted(client, user_headers, name):
    body = {"token": _token(client, user_headers), "name": name}
    r = client.post(f"{API}/agents/enroll", json=body)
    assert r.status_code == 201, r.text


@pytest.mark.parametrize("name", ["‍\U0001f600 pc", "pc \U0001f600‍", "a‍\U0001f600", "\U0001f600‍a"])
def test_zwj_outside_emoji_sequence_rejected(client, user_headers, name):
    body = {"token": _token(client, user_headers), "name": name}
    assert client.post(f"{API}/agents/enroll", json=body).status_code == 422


def test_names_are_nfc_normalised(client, user_headers):
    decomposed = "Café laptop"
    r = client.post(
        f"{API}/agents/enroll", json={"token": _token(client, user_headers), "name": decomposed}
    )
    assert r.status_code == 201, r.text
    agents = client.get(f"{API}/agents", headers=user_headers).json()
    assert [a["name"] for a in agents] == ["Café laptop"]


def test_machine_fields_strip_invisible_chars(client, user_headers):
    body = {
        "token": _token(client, user_headers),
        "name": "pc",
        "hostname": "ad min​﻿",
        "os": "Lin ux \U0001f468‍\U0001f469",
    }
    r = client.post(f"{API}/agents/enroll", json=body)
    assert r.status_code == 201, r.text
    (agent,) = client.get(f"{API}/agents", headers=user_headers).json()
    assert agent["hostname"] == "admin"
    assert agent["os"] == "Linux \U0001f468‍\U0001f469"  # emoji joiner kept


def test_unsafe_helpers():
    assert has_unsafe("A B") and has_unsafe("‮") and has_unsafe("\x85")
    assert not has_unsafe("\U0001f468‍\U0001f469") and not has_unsafe("Küche")
    assert strip_unsafe("a‍b") == "ab"
    assert strip_unsafe("\U0001f468‍\U0001f469") == "\U0001f468‍\U0001f469"


# =================================================================== CT3-03
class OOMRedis:
    """A Redis client whose writes fail like a real one at maxmemory with noeviction."""

    def xadd(self, *a, **kw):
        # redis-py maps the "-OOM ..." reply to OutOfMemoryError (code prefix stripped)
        raise redis.exceptions.OutOfMemoryError(
            "command not allowed when used memory > 'maxmemory'."
        )

    pipeline = xadd  # the CT4-01 ingest budget counter is a write too (and fails open)
    info = xadd  # CT4-10 backpressure probe fails open the same way


def test_ingest_maps_redis_oom_to_503(client, agent_creds, caplog):
    from app.ingest.stream import get_redis
    from app.main import app

    app.dependency_overrides[get_redis] = lambda: OOMRedis()
    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    r = client.post(f"{API}/ingest/batch", json={"flows": [make_flow()]}, headers=key)
    assert r.status_code == 503, r.text
    assert r.headers["retry-after"] == "30"
    assert "ingest buffer full" in caplog.text
    r = client.post(f"{API}/ingest", json=make_flow(), headers=key)
    assert r.status_code == 503


def test_ingest_maps_fakeredis_oom_to_503(client, agent_creds, redis_client, monkeypatch):
    def full(*a, **kw):
        raise redis.exceptions.OutOfMemoryError(
            "command not allowed when used memory > 'maxmemory'."
        )

    monkeypatch.setattr(redis_client, "xadd", full)
    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    r = client.post(f"{API}/ingest/batch", json={"flows": [make_flow()]}, headers=key)
    assert r.status_code == 503


def test_worker_deletes_processed_entries(
    client, agent_creds, redis_client, settings, session_factory
):
    from app.worker import Worker

    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    for _ in range(3):
        r = client.post(f"{API}/ingest/batch", json={"flows": [make_flow()]}, headers=key)
        assert r.status_code == 202
    assert redis_client.xlen(settings.flow_stream) == 3
    worker = Worker(redis_client, DetectionEngine(), "test-consumer")
    worker.sessions = session_factory
    worker.ensure_group()
    resp = redis_client.xreadgroup(
        settings.consumer_group, "test-consumer", {settings.flow_stream: ">"}, count=10
    )
    worker.handle(resp[0][1])
    assert redis_client.xlen(settings.flow_stream) == 0  # only the backlog stays in memory
    assert redis_client.xpending(settings.flow_stream, settings.consumer_group)["pending"] == 0
    with session_factory() as s:
        assert len(s.scalars(select(Flow)).all()) == 3


def test_worker_trims_entries_acked_by_older_versions(
    client, agent_creds, redis_client, settings, session_factory
):
    from app.worker import Worker

    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    for _ in range(4):
        client.post(f"{API}/ingest/batch", json={"flows": [make_flow()]}, headers=key)
    worker = Worker(redis_client, DetectionEngine(), "test-consumer")
    worker.sessions = session_factory
    worker.ensure_group()
    entries = redis_client.xreadgroup(
        settings.consumer_group, "old", {settings.flow_stream: ">"}, count=3
    )[0][1]
    # an old worker acked the first two without deleting them; the third is still pending
    redis_client.xack(settings.flow_stream, settings.consumer_group, entries[0][0], entries[1][0])
    assert worker.trim_processed() == 2
    left = [e[0] for e in redis_client.xrange(settings.flow_stream)]
    assert left == [entries[2][0], left[-1]] and len(left) == 2
    # nothing pending -> everything up to the last delivered id goes
    redis_client.xack(settings.flow_stream, settings.consumer_group, entries[2][0])
    assert worker.trim_processed() == 1
    assert redis_client.xlen(settings.flow_stream) == 1  # the undelivered 4th entry stays


COMPOSE = Path(__file__).resolve().parents[2] / "deploy" / "docker-compose.yml"


@pytest.mark.skipif(not COMPOSE.exists(), reason="deploy/ not in this checkout")
def test_compose_sets_redis_memory_ceiling():
    text = COMPOSE.read_text()
    assert "--maxmemory" in text and "${REDIS_MAXMEMORY:-256mb}" in text
    assert "--maxmemory-policy" in text and "noeviction" in text
