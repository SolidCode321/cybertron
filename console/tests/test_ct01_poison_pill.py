"""CT-01 (docs/security/round-1.md): poison-pill flow records must never wedge the worker.

(a) the ingest schema rejects non-finite numbers and out-of-range values (422);
(b) the stream producer refuses NaN/Infinity;
(c) the worker skips bad records, retries a failing message a bounded number of times, then
    dead-letters it to ``cybertron:flows:dead`` and keeps processing the rest of the stream.
"""

import json
import time
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError

from app.detection.engine import DetectionEngine
from app.ingest.stream import publish_flows
from app.models import Agent, Flow, User
from app.worker import Worker, process_message
from tests.conftest import make_flow

API = "/api/v1"


def _post_raw(client, key: str, body: str, path: str = "/ingest"):
    return client.post(
        f"{API}{path}",
        content=body,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )


# ------------------------------------------------------------------ (a) schema
class TestIngestSchema:
    @pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity", "1e999"])
    def test_non_finite_feature_rejected(self, client, agent_creds, token):
        flow = json.dumps(make_flow(features={"x": 1.0}))
        body = flow.replace('"x": 1.0', f'"x": {token}')
        assert token in body
        r = _post_raw(client, agent_creds["api_key"], body)
        assert r.status_code == 422, r.text
        batch = '{"flows": [' + body + "]}"
        assert _post_raw(client, agent_creds["api_key"], batch, "/ingest/batch").status_code == 422

    @pytest.mark.parametrize(
        "field,value",
        [
            ("flow_start_ms", 10**30),  # OverflowError in datetime.fromtimestamp
            ("flow_end_ms", 10**19),
            ("flow_start_ms", 1),  # 1970
            ("flow_end_ms", int(time.time() * 1000) + 3 * 86_400_000),  # 3 days ahead
            ("bidirectional_bytes", 2**53),
            ("bidirectional_packets", -1),
            ("duration_ms", 2**63),
            ("src2dst_bytes", 2**64),
            ("src_port", 65536),
            ("protocol", 256),
            ("ip_version", 1000),
        ],
    )
    def test_out_of_range_rejected(self, client, agent_creds, field, value):
        r = client.post(
            f"{API}/ingest",
            json=make_flow(**{field: value}),
            headers={"Authorization": f"Bearer {agent_creds['api_key']}"},
        )
        assert r.status_code == 422, (field, value, r.text)

    @pytest.mark.parametrize(
        "override",
        [
            {"requested_server_name": "evil\u0000.example"},  # Postgres text rejects NUL
            {"application_name": "\u0000"},
            {"features": {"a\u0000b": 1.0}},
        ],
    )
    def test_nul_characters_rejected(self, client, agent_creds, override):
        r = client.post(
            f"{API}/ingest",
            json=make_flow(**override),
            headers={"Authorization": f"Bearer {agent_creds['api_key']}"},
        )
        assert r.status_code == 422, r.text

    def test_feature_count_and_key_length_bounded(self, client, agent_creds):
        key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
        many = make_flow(features={f"f{i}": 1.0 for i in range(257)})
        assert client.post(f"{API}/ingest", json=many, headers=key).status_code == 422
        long_key = make_flow(features={"k" * 65: 1.0})
        assert client.post(f"{API}/ingest", json=long_key, headers=key).status_code == 422
        ok = make_flow(
            flow_start_ms=int(time.time() * 1000),
            flow_end_ms=int(time.time() * 1000) + 5,
            features={f"f{i}": float(i) for i in range(256)},
        )
        assert client.post(f"{API}/ingest", json=ok, headers=key).status_code == 202


# ------------------------------------------------------------------ (b) producer
def test_producer_refuses_non_finite(redis_client):
    with pytest.raises(ValueError):
        publish_flows(redis_client, uuid.uuid4(), uuid.uuid4(), [{"features": {"x": float("nan")}}])
    with pytest.raises(ValueError):
        publish_flows(redis_client, uuid.uuid4(), uuid.uuid4(), [{"x": float("inf")}])


# ------------------------------------------------------------------ (c) worker
@pytest.fixture
def tenant(session_factory):
    with session_factory() as s:
        user = User(email="w@example.com", password_hash="x")
        s.add(user)
        s.flush()
        agent = Agent(user_id=user.id, name="a", key_hash=uuid.uuid4().hex, key_prefix="ctk_w")
        s.add(agent)
        s.commit()
        return user.id, agent.id


def _xadd(redis_client, settings, user_id, agent_id, flows) -> str:
    # Plain json.dumps (allow_nan=True): simulates entries written before the fix / by others.
    return redis_client.xadd(
        settings.flow_stream,
        {"user_id": str(user_id), "agent_id": str(agent_id), "flows": json.dumps(flows)},
    )


def _worker(redis_client, session_factory, engine=None) -> Worker:
    w = Worker(redis_client, engine or DetectionEngine(), "test-consumer")
    w.sessions = session_factory
    w.retry_sleep_s = 0
    w.block_ms = 1
    w.ensure_group()
    return w


def _flow_count(session_factory) -> int:
    with session_factory() as s:
        return s.scalar(select(func.count()).select_from(Flow))


class ExplodingEngine(DetectionEngine):
    """Raises for any message containing dst_port 6666: an unforeseen poison/bug."""

    def score_batch(self, session, user_id, agent_id, flows):
        if any(f.get("dst_port") == 6666 for f in flows):
            raise RuntimeError("boom: unscoreable flow")
        return super().score_batch(session, user_id, agent_id, flows)


def test_poison_records_in_stream_are_skipped_not_fatal(
    redis_client, settings, session_factory, tenant
):
    """The red-team PoC payloads, injected straight into the stream (bypassing the API)."""
    user_id, agent_id = tenant
    w = _worker(redis_client, session_factory)
    _xadd(
        redis_client,
        settings,
        user_id,
        agent_id,
        [
            make_flow(flow_start_ms=10**30),  # OverflowError before the fix
            make_flow(features={"x": float("nan")}),
            make_flow(features={"x": float("inf")}),
            make_flow(requested_server_name="nul\u0000name"),
            make_flow(dst_port=8443),  # the one good record
        ],
    )
    _xadd(redis_client, settings, user_id, agent_id, [make_flow(dst_port=8080)])
    for _ in range(5):
        w.step()
    assert _flow_count(session_factory) == 2
    assert redis_client.xpending(settings.flow_stream, settings.consumer_group)["pending"] == 0
    assert redis_client.xlen(settings.flow_dead_letter_stream) == 0


def test_poison_message_dead_lettered_and_stream_keeps_flowing(
    redis_client, settings, session_factory, tenant, caplog
):
    user_id, agent_id = tenant
    w = _worker(redis_client, session_factory, ExplodingEngine())
    _xadd(redis_client, settings, user_id, agent_id, [make_flow(dst_port=1)])
    poison_id = _xadd(redis_client, settings, user_id, agent_id, [make_flow(dst_port=6666)])
    _xadd(redis_client, settings, user_id, agent_id, [make_flow(dst_port=2)])

    with caplog.at_level("WARNING", logger="cybertron.worker"):
        for i in range(30):
            w.step()
            if i == 3:  # a message arriving while the poison is being retried
                _xadd(redis_client, settings, user_id, agent_id, [make_flow(dst_port=3)])

    assert _flow_count(session_factory) == 3  # every good message was stored
    assert redis_client.xpending(settings.flow_stream, settings.consumer_group)["pending"] == 0
    dead = redis_client.xrange(settings.flow_dead_letter_stream)
    assert len(dead) == 1
    fields = dead[0][1]
    assert fields["entry_id"] == poison_id
    assert fields["user_id"] == str(user_id) and fields["agent_id"] == str(agent_id)
    assert "boom" in fields["error"] and fields["attempts"] == str(settings.flow_max_deliveries)
    assert json.loads(fields["flows"])[0]["dst_port"] == 6666  # payload kept for replay
    errors = [r for r in caplog.records if r.levelname == "ERROR"]
    assert any("dead-lettering" in r.getMessage() for r in errors)
    assert w.failures == {}


def test_database_outage_is_not_dead_lettered(redis_client, settings, session_factory, tenant):
    """If the database itself is down, nothing is dead-lettered: entries stay pending."""
    user_id, agent_id = tenant

    class DownEngine(DetectionEngine):
        def score_batch(self, *_a, **_k):
            raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    w = _worker(redis_client, session_factory, DownEngine())
    w._db_alive = lambda: False
    _xadd(redis_client, settings, user_id, agent_id, [make_flow()])
    resp = redis_client.xreadgroup(
        settings.consumer_group, "test-consumer", {settings.flow_stream: ">"}, count=10
    )
    for _ in range(settings.flow_max_deliveries + 2):
        with pytest.raises(OperationalError):
            w.handle(resp[0][1])
    assert redis_client.xlen(settings.flow_dead_letter_stream) == 0
    assert redis_client.xpending(settings.flow_stream, settings.consumer_group)["pending"] == 1


def test_process_message_counts_skipped(db, tenant):
    user_id, agent_id = tenant
    msg = {
        "user_id": str(user_id),
        "agent_id": str(agent_id),
        "flows": json.dumps(
            [make_flow(), make_flow(flow_start_ms=10**30), make_flow(src_port=10**9), "junk"]
        ),
    }
    assert process_message(db, DetectionEngine(), msg) == {"flows": 1, "alerts": 0, "skipped": 3}
