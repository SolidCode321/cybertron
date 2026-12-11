"""Phase 1c-c: per-device adaptive anomaly baseline (docs/CONTRACT.md)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pytest
from alembic import command
from alembic.config import Config
from cybertron_ml.features import from_flow_records
from sklearn.ensemble import IsolationForest
from sqlalchemy import create_engine, inspect, select

from app import baseline_eval
from app.baseline import (
    RECORD_COLUMNS,
    build_pipeline,
    dump_model,
    fit_baseline,
    flow_row_to_record,
    load_model,
    poisoned_mask,
    run_baseline_cycle,
)
from app.core.config import Settings
from app.detection.baselines import BaselineCache
from app.detection.engine import DetectionEngine
from app.detection.models import ModelBundle
from app.models import Agent, Alert, DeviceBaseline, Flow, Rule, User
from app.worker import _flow_row, process_message
from tests.conftest import enroll_agent, register_and_login
from tests.test_ml_engine import FakeClock, fake_bundle

CONSOLE_DIR = Path(__file__).resolve().parent.parent
MIN = 500


def settings(**kw) -> Settings:
    base = {
        "baseline_min_flows": MIN,
        "baseline_window_days": 7,
        "baseline_retrain_hours": 24,
        "baseline_max_flows": 20_000,
        "baseline_fpr": 0.01,
    }
    base.update(kw)
    return Settings(**base)


# ------------------------------------------------------------------ realistic records
def _stats(rng, n: int, mean_size: float, span_ms: float, prefix: str) -> dict[str, float]:
    if n <= 0:
        return {}
    sizes = rng.lognormal(np.log(max(mean_size, 1.0)), 0.4, size=n)
    piat = span_ms / max(n - 1, 1)
    return {
        f"{prefix}_min_ps": float(sizes.min().round()),
        f"{prefix}_max_ps": float(sizes.max().round()),
        f"{prefix}_mean_ps": round(float(sizes.mean()), 3),
        f"{prefix}_stddev_ps": round(float(sizes.std()), 3),
        f"{prefix}_min_piat_ms": 0.0 if n < 2 else round(piat * rng.uniform(0, 0.5), 3),
        f"{prefix}_mean_piat_ms": round(piat if n > 1 else 0.0, 3),
        f"{prefix}_stddev_piat_ms": round(piat * rng.uniform(0.1, 0.9) if n > 1 else 0.0, 3),
        f"{prefix}_max_piat_ms": round(piat * rng.uniform(1.0, 3.0) if n > 1 else 0.0, 3),
    }


def realistic_record(rng, start_ms: int, scale: float = 1.0) -> dict:
    """An nfstream-like FlowRecord from a home device (DNS / HTTPS / bulk download mix).

    ``scale`` multiplies sizes and durations (a "shifted" domain for the global model).
    """
    kind = rng.choice(["dns", "https", "bulk"], p=[0.4, 0.5, 0.1])
    if kind == "dns":
        proto, dport, up, down = 17, 53, 1, 1
        up_size, down_size, dur = 40.0, 120.0, float(rng.integers(1, 40))
    elif kind == "https":
        proto, dport = 6, 443
        up, down = int(rng.integers(6, 30)), int(rng.integers(6, 40))
        up_size, down_size, dur = 180.0, 900.0, float(rng.integers(100, 8000))
    else:
        proto, dport = 6, 443
        up, down = int(rng.integers(50, 200)), int(rng.integers(300, 1500))
        up_size, down_size, dur = 60.0, 1300.0, float(rng.integers(2000, 30000))
    up_size, down_size, dur = up_size * scale, down_size * scale, max(1.0, dur * scale)
    feats = {
        **_stats(rng, up, up_size, dur, "src2dst"),
        **_stats(rng, down, down_size, dur, "dst2src"),
        **_stats(rng, up + down, (up_size + down_size) / 2, dur, "bidirectional"),
    }
    if proto == 6:
        feats.update(
            bidirectional_syn_packets=2,
            bidirectional_ack_packets=up + down - 1,
            bidirectional_psh_packets=int(rng.integers(1, max(2, up))),
            bidirectional_fin_packets=2,
            bidirectional_rst_packets=0,
            bidirectional_urg_packets=0,
        )
    up_bytes = int(round(feats["src2dst_mean_ps"] * up))
    down_bytes = int(round(feats["dst2src_mean_ps"] * down))
    return {
        "flow_start_ms": start_ms,
        "flow_end_ms": start_ms + int(dur),
        "src_ip": "192.168.1.23",
        "src_port": int(rng.integers(32768, 60999)),
        "dst_ip": f"203.0.113.{int(rng.integers(1, 254))}",
        "dst_port": dport,
        "protocol": proto,
        "ip_version": 4,
        "src_mac": "aa:bb:cc:dd:ee:ff",
        "bidirectional_packets": up + down,
        "bidirectional_bytes": up_bytes + down_bytes,
        "src2dst_packets": up,
        "src2dst_bytes": up_bytes,
        "dst2src_packets": down,
        "dst2src_bytes": down_bytes,
        "duration_ms": int(dur),
        "application_name": "DNS" if dport == 53 else "TLS",
        "requested_server_name": "example.com",
        "features": feats,
    }


def records(n: int, seed: int = 0, scale: float = 1.0) -> list[dict]:
    rng = np.random.default_rng(seed)
    base = 1_765_000_000_000
    return [realistic_record(rng, base + i * 1000, scale) for i in range(n)]


@pytest.fixture
def tenant(db):
    user = User(email="base@example.com", password_hash="x")
    db.add(user)
    db.flush()
    agent = Agent(user_id=user.id, name="laptop", key_hash=uuid.uuid4().hex, key_prefix="ctk_x")
    db.add(agent)
    db.commit()
    return user, agent


def add_flows(db, user, agent, recs, verdict="benign", tier="ml", received_at=None) -> None:
    for rec in recs:
        f = _flow_row(user.id, agent.id, rec)
        f.verdict, f.tier, f.confidence = verdict, tier, 0.9
        if received_at is not None:
            f.received_at = received_at
        db.add(f)
    db.commit()


def baseline_row(db, agent) -> DeviceBaseline | None:
    db.expire_all()
    return db.get(DeviceBaseline, agent.id)


# ------------------------------------------------------------------ persistence
def test_flow_row_round_trip_rebuilds_identical_features(db, tenant):
    user, agent = tenant
    originals = records(20, seed=3)
    originals[0].pop("duration_ms")  # falls back to flow_end - flow_start
    add_flows(db, user, agent, originals)
    db.expire_all()
    rows = db.scalars(select(Flow).where(Flow.agent_id == agent.id).order_by(Flow.id)).all()
    rebuilt = [flow_row_to_record(r) for r in rows]
    np.testing.assert_array_equal(from_flow_records(rebuilt), from_flow_records(originals))
    # Single-record form (as specified) and the column-only Row form used for training.
    assert np.array_equal(
        from_flow_records([flow_row_to_record(rows[1])]), from_flow_records([originals[1]])
    )
    col_rows = db.execute(
        select(*RECORD_COLUMNS).where(Flow.agent_id == agent.id).order_by(Flow.id)
    ).all()
    np.testing.assert_array_equal(
        from_flow_records([flow_row_to_record(r) for r in col_rows]),
        from_flow_records(originals),
    )
    assert rebuilt[1]["flow_start_ms"] == originals[1]["flow_start_ms"]
    assert rebuilt[1]["features"] == originals[1]["features"]


# ------------------------------------------------------------------ training cycle
def test_training_trigger_at_min_flows(db, session_factory, tenant):
    user, agent = tenant
    recs = records(MIN, seed=1)
    add_flows(db, user, agent, recs[: MIN - 1])
    assert run_baseline_cycle(session_factory, settings()) == []
    row = baseline_row(db, agent)
    assert row.status == "learning" and row.eligible_flows == MIN - 1 and row.version == 0
    assert row.model is None and row.trained_at is None

    add_flows(db, user, agent, recs[MIN - 1 :])
    results = run_baseline_cycle(session_factory, settings())
    assert [r.agent_id for r in results] == [agent.id]
    row = baseline_row(db, agent)
    assert row.status == "active" and row.eligible_flows == MIN and row.n_train == MIN
    assert row.version == 1 and row.model and row.threshold is not None
    assert row.trained_at is not None and row.feature_version == "1"


def test_eligibility_excludes_rules_and_ml_flags(db, session_factory, tenant):
    user, agent = tenant
    recs = records(560, seed=2)
    add_flows(db, user, agent, recs[:400], verdict="benign", tier="ml")
    add_flows(db, user, agent, recs[400:450], verdict="unknown", tier=None)
    add_flows(db, user, agent, recs[450:470], verdict="suspicious", tier="anomaly")  # kept
    add_flows(db, user, agent, recs[470:490], verdict="benign", tier="rules")  # allow rule
    add_flows(db, user, agent, recs[490:520], verdict="malicious", tier="rules")
    add_flows(db, user, agent, recs[520:540], verdict="suspicious", tier="rules")  # scans
    add_flows(db, user, agent, recs[540:560], verdict="malicious", tier="ml")
    old = datetime.now(UTC) - timedelta(days=8)
    add_flows(db, user, agent, records(30, seed=9), received_at=old)  # outside the window
    run_baseline_cycle(session_factory, settings())
    assert baseline_row(db, agent).eligible_flows == 400 + 50 + 20 + 20


def test_training_split_and_validation_threshold(db, session_factory, tenant):
    """Fit on the oldest 80%, threshold = q_eff quantile of the newest 20% (not refitted)."""
    user, agent = tenant
    recs = records(2000, seed=4)
    add_flows(db, user, agent, recs)
    (result,) = run_baseline_cycle(session_factory, settings())
    row = baseline_row(db, agent)
    model = load_model(row.model)
    X = from_flow_records(recs)  # noqa: N806
    # The stored model is the one fitted on the oldest 1600 flows only.
    ref = build_pipeline().fit(X[:1600])
    np.testing.assert_allclose(model.score_samples(X), ref.score_samples(X))
    val = model.score_samples(X[1600:])
    assert row.threshold == pytest.approx(float(np.quantile(val, 0.01)))
    assert row.algo == "m2" and row.n_train == 2000
    assert result.n_train == 2000 and result.threshold == pytest.approx(row.threshold)
    assert row.services == [[6, 443], [17, 53]] and result.n_services == 2


def test_fit_baseline_q_eff_never_below_one_validation_score():
    recs = records(500, seed=40)
    fitted = fit_baseline(recs, fpr=0.0025, val_fraction=0.2)
    assert (fitted.n_fit, fitted.n_val) == (400, 100)
    assert fitted.q_eff == pytest.approx(0.01)  # max(0.0025, 1/100)
    assert fitted.threshold == pytest.approx(float(np.quantile(fitted.val_scores, 0.01)))
    big = fit_baseline(records(2000, seed=41), fpr=0.0025, val_fraction=0.2)
    assert big.q_eff == pytest.approx(0.0025) and big.n_val == 400
    with pytest.raises(ValueError):
        fit_baseline(recs, fpr=0.01, val_fraction=1.0)


def test_default_settings_are_m2():
    s = Settings()
    assert s.baseline_fpr == 0.0025 and s.baseline_val_fraction == 0.2
    assert s.baseline_min_flows == 500
    assert s.anomaly_alert_min_flows == 2 and s.anomaly_alert_gate_s == 300


def test_max_flows_caps_training_set(db, session_factory, tenant):
    user, agent = tenant
    add_flows(db, user, agent, records(700, seed=5))
    run_baseline_cycle(session_factory, settings(baseline_max_flows=600))
    row = baseline_row(db, agent)
    assert row.n_train == 600 and row.eligible_flows == 700


def test_retrain_after_retrain_hours(db, session_factory, tenant):
    user, agent = tenant
    add_flows(db, user, agent, records(MIN, seed=6))
    now = datetime.now(UTC)
    assert len(run_baseline_cycle(session_factory, settings(), now=now)) == 1
    assert run_baseline_cycle(session_factory, settings(), now=now + timedelta(hours=1)) == []
    assert run_baseline_cycle(session_factory, settings(), now=now + timedelta(hours=23)) == []
    assert baseline_row(db, agent).version == 1
    later = now + timedelta(hours=24, minutes=1)
    assert len(run_baseline_cycle(session_factory, settings(), now=later)) == 1
    row = baseline_row(db, agent)
    assert row.version == 2 and row.trained_at.replace(tzinfo=UTC) == later


def test_revoked_agents_are_not_trained(db, session_factory, tenant):
    user, agent = tenant
    add_flows(db, user, agent, records(MIN, seed=7))
    agent.revoked_at = datetime.now(UTC)
    db.commit()
    assert run_baseline_cycle(session_factory, settings()) == []


# ------------------------------------------------------------------ scoring
OUTLIER = {
    "flow_start_ms": 1_765_000_000_000,
    "flow_end_ms": 1_765_000_090_000,
    "src_ip": "192.168.1.23",
    "src_port": 40000,
    "dst_ip": "198.51.100.7",
    "dst_port": 4444,
    "protocol": 6,
    "bidirectional_packets": 250_000,
    "bidirectional_bytes": 300_000_000,
    "src2dst_packets": 249_000,
    "src2dst_bytes": 299_000_000,
    "dst2src_packets": 1000,
    "dst2src_bytes": 1_000_000,
    "duration_ms": 90_000,
    "features": {"bidirectional_urg_packets": 500, "bidirectional_max_piat_ms": 80_000.0},
}


def test_scoring_uses_device_baseline_when_active(db, session_factory, tenant):
    user, agent = tenant
    recs = records(MIN, seed=8)
    # Global model that calls everything anomalous (like the CIC-IDS2017 model on cloud CDNs).
    engine = DetectionEngine(models=fake_bundle(anomaly_score=-2.0))
    normal = records(1, seed=99)[0]

    # Learning: no baseline row yet -> global model.
    v = engine.score(db, user.id, agent.id, normal)
    assert v.verdict == "suspicious" and v.reason.startswith("Anomaly: unlike normal traffic")

    add_flows(db, user, agent, recs)
    run_baseline_cycle(session_factory, settings())
    engine.baselines.invalidate()
    v = engine.score(db, user.id, agent.id, normal)
    assert v.verdict == "benign" and v.tier == "anomaly"
    assert v.reason.startswith("Normal for this device (score=")
    v = engine.score(db, user.id, agent.id, OUTLIER)
    assert v.verdict == "suspicious" and v.tier == "anomaly" and v.kind == "unusual_activity"
    assert v.reason.startswith("Unusual for this device (score=-")

    # Another agent of the same user (no baseline) still uses the global model.
    other = Agent(user_id=user.id, name="b", key_hash=uuid.uuid4().hex, key_prefix="ctk_b")
    db.add(other)
    db.commit()
    v = engine.score(db, user.id, other.id, normal)
    assert v.reason.startswith("Anomaly: unlike normal traffic")


def test_baseline_works_without_global_models(db, session_factory, tenant):
    user, agent = tenant
    add_flows(db, user, agent, records(MIN, seed=10))
    run_baseline_cycle(session_factory, settings())
    engine = DetectionEngine()  # rules-only console
    assert not engine.models.loaded
    batch = [records(1, seed=11)[0], OUTLIER]
    v_normal, v_out = engine.score_batch(db, user.id, agent.id, batch, aggregate=False)
    assert v_normal.verdict == "benign" and v_normal.reason.startswith("Normal for this device")
    assert v_out.verdict == "suspicious" and v_out.reason.startswith("Unusual for this device")


def test_classifier_still_runs_with_baseline(db, session_factory, tenant):
    user, agent = tenant
    add_flows(db, user, agent, records(MIN, seed=12))
    run_baseline_cycle(session_factory, settings())
    engine = DetectionEngine(models=fake_bundle([[0.0, 0.0, 1.0]]))
    v = engine.score(db, user.id, agent.id, records(1, seed=13)[0])
    assert v.verdict == "malicious" and v.tier == "ml"


def test_cache_refreshes_on_version_bump(db, session_factory, tenant):
    user, agent = tenant
    add_flows(db, user, agent, records(MIN, seed=14))
    now = datetime.now(UTC)
    run_baseline_cycle(session_factory, settings(), now=now)
    t = [0.0]
    cache = BaselineCache(ttl=60.0, clock=lambda: t[0])
    first = cache.get(db, agent.id)
    assert first is not None and first.version == 1 and cache.loads == 1

    run_baseline_cycle(session_factory, settings(), now=now + timedelta(hours=25))
    db.expire_all()
    t[0] = 30.0
    assert cache.get(db, agent.id) is first  # within the TTL: no DB check
    t[0] = 61.0
    second = cache.get(db, agent.id)
    assert second.version == 2 and second is not first and cache.loads == 2
    t[0] = 200.0
    assert cache.get(db, agent.id) is second and cache.loads == 2  # same version: no reload


def test_cache_ignores_learning_and_corrupt_baselines(db, tenant):
    user, agent = tenant
    cache = BaselineCache(ttl=0.0)
    assert cache.get(db, agent.id) is None
    db.add(
        DeviceBaseline(
            agent_id=agent.id,
            user_id=user.id,
            status="active",
            eligible_flows=600,
            n_train=600,
            threshold=-0.6,
            model=b"not a model",
            feature_version="1",
            trained_at=datetime.now(UTC),
            version=1,
        )
    )
    db.commit()
    assert cache.get(db, agent.id) is None  # logged, falls back to the global model


# ------------------------------------------------------------------ API
def test_agents_api_baseline_object(client, session_factory):
    headers = register_and_login(client, "bob@example.com")
    creds = enroll_agent(client, headers)
    r = client.get("/api/v1/agents", headers=headers)
    assert r.status_code == 200
    assert r.json()[0]["baseline"] == {
        "status": "learning",
        "eligible_flows": 0,
        "min_flows": 500,
        "progress": 0.0,
        "trained_at": None,
        "version": 0,
    }
    agent_id = uuid.UUID(creds["agent_id"])
    with session_factory() as s:
        agent = s.get(Agent, agent_id)
        row = DeviceBaseline(
            agent_id=agent_id,
            user_id=agent.user_id,
            status="learning",
            eligible_flows=300,
            n_train=0,
            feature_version="",
            version=0,
        )
        s.add(row)
        s.commit()
    b = client.get("/api/v1/agents", headers=headers).json()[0]["baseline"]
    assert b["status"] == "learning" and b["progress"] == 0.6 and b["eligible_flows"] == 300

    trained = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    with session_factory() as s:
        row = s.get(DeviceBaseline, agent_id)
        row.status, row.eligible_flows, row.version, row.trained_at = "active", 800, 3, trained
        s.commit()
    b = client.get("/api/v1/agents", headers=headers).json()[0]["baseline"]
    assert b["status"] == "active" and b["progress"] == 1.0 and b["version"] == 3
    assert datetime.fromisoformat(b["trained_at"].replace("Z", "+00:00")) == trained
    assert "model" not in b and "threshold" not in b

    # Another tenant never sees this device or its baseline.
    other = register_and_login(client, "eve@example.com")
    assert client.get("/api/v1/agents", headers=other).json() == []


# ------------------------------------------------------------------ evaluation CLI
def shifted_global_bundle(n: int = 3000) -> ModelBundle:
    """A global anomaly model trained on a different "normal" (sizes/durations x0.05)."""
    X = from_flow_records(records(n, seed=50, scale=0.05))  # noqa: N806
    iso = IsolationForest(n_estimators=100, random_state=0).fit(X)
    threshold = float(np.quantile(iso.score_samples(X), 0.01))
    return ModelBundle(
        anomaly=iso,
        thresholds={"anomaly_score": threshold},
        card={"model_version": "shifted"},
    )


def test_evaluate_device_baseline_beats_shifted_global_model():
    result = baseline_eval.evaluate(records(4000, seed=21), 0.7, shifted_global_bundle(), 0.01)
    assert result["mode"] == "split"
    assert result["n_train"] == 2800 and result["n_test"] == 1200
    d = result["device_baseline"]
    device = d["test_flag_rate"]
    glob = result["global_model"]["test_flag_rate"]
    assert 0.002 <= device <= 0.04, result
    assert d["new_service_rate"] == 0.0 and d["q_eff"] == pytest.approx(0.01)
    assert glob >= 0.2 and glob > 5 * device, result
    assert "Device baseline: flags" in baseline_eval.summary(result)


def test_evaluate_rolling_folds_and_new_service_rate():
    recs = records(4000, seed=24)  # one flow per second: ~1.1 h
    for r in recs[3500:3510]:  # a service first used in the last fold
        r["dst_port"] = 3306
    folds = baseline_eval.make_folds(4000 / 3600, first=0.5, step=0.2)
    assert [round(f.t0, 2) for f in folds] == [0.5, 0.7, 0.9, 1.1]
    result = baseline_eval.evaluate(recs, bundle=shifted_global_bundle(), fpr=0.0025, folds=folds)
    assert result["mode"] == "folds" and len(result["folds"]) == 4
    for f in result["folds"]:  # rolling origin: train on everything before the test window
        assert f["train_h"][1] == f["test_h"][0] and f["n_train"] > 1000
    p = result["pooled"]
    assert p["n_test"] == sum(f["n_test"] for f in result["folds"])
    assert p["new_service_flagged"] == 10 and p["new_service_rate"] > 0
    assert p["test_flag_rate"] <= 0.05 and p["global_test_flag_rate"] >= 0.2
    text = baseline_eval.summary(result)
    assert "rolling folds" in text and "new-service rate" in text
    # Default folds: 3 over the second half of the span.
    auto = baseline_eval.evaluate(records(1000, seed=25))
    assert len(auto["folds"]) == 3 and auto["pooled"]["n_test"] >= 450


def test_count_alerts_applies_the_gate():
    t = [0.0, 1000.0, 1100.0, 1150.0, 5000.0]
    keys = ["a"] * 5
    flags = [True] * 5
    # 0: gated, 1000: gated (> 300 s later), 1100: opens, 1150: repeat, 5000: gated
    assert baseline_eval.count_alerts(t, keys, flags, 2, 300.0, 900.0) == 1
    assert baseline_eval.count_alerts(t, keys, flags, 1, 300.0, 900.0) == 3


def test_eval_cli_main(db, session_factory, tenant, monkeypatch, capsys):
    user, agent = tenant
    add_flows(db, user, agent, records(1000, seed=22))
    add_flows(db, user, agent, records(50, seed=23), verdict="malicious", tier="ml")  # excluded
    import app.core.db as core_db

    monkeypatch.setattr(core_db, "get_sessionmaker", lambda: session_factory)
    monkeypatch.setattr(baseline_eval, "get_model_bundle", shifted_global_bundle)
    assert baseline_eval.main(["--agent", str(agent.id), "--split", "0.7"]) == 0
    out = capsys.readouterr().out
    doc = json.loads(out[: out.index("\n}\n") + 2])
    assert doc["agent_id"] == str(agent.id) and doc["n_flows"] == 1000
    assert doc["n_train"] == 700 and doc["global_model"]["model_version"] == "shifted"
    assert "Global model:" in out

    # Default: rolling folds; --first/--step choose them explicitly.
    assert baseline_eval.main(["--agent", str(agent.id)]) == 0
    out = capsys.readouterr().out
    doc = json.loads(out[: out.index("\n}\n") + 2])
    assert doc["mode"] == "folds" and len(doc["folds"]) == 3
    assert "new_service_rate" in doc["pooled"]
    assert baseline_eval.main(["--agent", str(agent.id), "--first", "0.1", "--step", "0.05"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out[: out.index("\n}\n") + 2])["mode"] == "folds"

    assert baseline_eval.main(["--agent", str(uuid.uuid4())]) == 2  # no flows


# ------------------------------------------------------------------ migration
def test_migration_0004_upgrade_downgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'b.db'}"
    cfg = Config(str(CONSOLE_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "0003_security")
    engine = create_engine(url)
    assert "device_baselines" not in inspect(engine).get_table_names()
    command.upgrade(cfg, "0004_device_baselines")
    insp = inspect(engine)
    assert "device_baselines" in insp.get_table_names()
    cols = {c["name"] for c in insp.get_columns("device_baselines")}
    assert cols == {
        "agent_id",
        "user_id",
        "status",
        "eligible_flows",
        "n_train",
        "threshold",
        "model",
        "feature_version",
        "trained_at",
        "version",
    }
    assert insp.get_pk_constraint("device_baselines")["constrained_columns"] == ["agent_id"]
    command.downgrade(cfg, "0003_security")
    assert "device_baselines" not in inspect(engine).get_table_names()
    engine.dispose()


# ------------------------------------------------------------------ M2: new services
def _usual_record(model, threshold: float, seed: int = 60, port: int = 443) -> dict:
    """A fresh HTTPS (or DNS) record whose *shape* is normal for the trained baseline."""
    for rec in records(200, seed=seed):
        if rec["dst_port"] == port and model.score_samples(from_flow_records([rec]))[0] > threshold:
            return rec
    raise AssertionError("no usual record found")


def test_new_service_is_flagged_with_plain_reason(db, session_factory, tenant):
    user, agent = tenant
    add_flows(db, user, agent, records(MIN, seed=61))
    run_baseline_cycle(session_factory, settings())
    row = baseline_row(db, agent)
    rec = _usual_record(load_model(row.model), row.threshold)
    engine = DetectionEngine()
    v = engine.score(db, user.id, agent.id, rec)
    assert v.verdict == "benign" and v.reason.startswith("Normal for this device")

    v = engine.score(db, user.id, agent.id, {**rec, "dst_port": 3306})
    assert v.verdict == "suspicious" and v.tier == "anomaly" and v.kind == "unusual_activity"
    assert v.reason == "First time this device used TCP port 3306"
    # The service is the lower port: a reply from 443 to an ephemeral port is still known.
    v = engine.score(db, user.id, agent.id, {**rec, "src_port": 443, "dst_port": 51000})
    assert v.verdict == "benign"
    udp = {
        **_usual_record(load_model(row.model), row.threshold, seed=62, port=53),
        "dst_port": 5353,
    }
    assert "UDP port 5353" in engine.score(db, user.id, agent.id, udp).reason
    # Shape *and* new service: the shape reason plus "; new service".
    v = engine.score(db, user.id, agent.id, OUTLIER)
    assert v.reason.startswith("Unusual for this device (score=") and v.reason.endswith(
        "; new service"
    )


# ------------------------------------------------------------------ M2: poisoning guard
def test_poisoning_guard_excludes_pairs_flagged_by_tier1_or_tier2(db, session_factory, tenant):
    user, agent = tenant
    t = datetime.now(UTC) - timedelta(hours=2)
    add_flows(db, user, agent, records(MIN, seed=70), received_at=t - timedelta(hours=1))
    attacker = "198.51.100.66"
    # An nmap-like burst: Tier 1 flagged some flows, Tier 3 only flagged others (eligible).
    flagged = [{**r, "dst_ip": attacker} for r in records(5, seed=71)]
    add_flows(db, user, agent, flagged, verdict="suspicious", tier="rules", received_at=t)
    near = [{**r, "dst_ip": attacker} for r in records(30, seed=72)]
    add_flows(db, user, agent, near, "suspicious", "anomaly", t + timedelta(minutes=4))
    reverse = [{**r, "src_ip": attacker, "dst_ip": r["src_ip"]} for r in records(5, seed=73)]
    add_flows(db, user, agent, reverse, "benign", "ml", t - timedelta(minutes=3))
    later = [{**r, "dst_ip": attacker} for r in records(7, seed=74)]
    add_flows(db, user, agent, later, "benign", "ml", t + timedelta(minutes=6))  # outside +-5 min

    (result,) = run_baseline_cycle(session_factory, settings())
    assert result.n_excluded == 30 + 5
    row = baseline_row(db, agent)
    assert row.eligible_flows == MIN + 30 + 5 + 7 and row.n_train == MIN + 7


def test_poisoned_mask_window():
    class R:
        def __init__(self, src, dst, at):
            self.src_ip, self.dst_ip, self.received_at = src, dst, at

    t = datetime(2026, 12, 1, tzinfo=UTC)
    flagged = [("a", "b", t)]
    rows = [
        R("a", "b", t + timedelta(seconds=300)),  # edge: inside
        R("b", "a", t - timedelta(seconds=120)),  # reverse direction
        R("a", "b", t + timedelta(seconds=301)),
        R("a", "c", t),
    ]
    assert poisoned_mask(rows, flagged, 300.0) == [True, True, False, False]


# ------------------------------------------------------------------ M2: anomaly alert gate
def _msg(user, agent, flows):
    return {"user_id": str(user.id), "agent_id": str(agent.id), "flows": json.dumps(flows)}


def _alerts(db):
    db.expire_all()
    return db.scalars(select(Alert).order_by(Alert.created_at)).all()


def test_anomaly_alert_gate(db, tenant):
    user, agent = tenant
    clock = FakeClock()
    engine = DetectionEngine(models=fake_bundle(anomaly_score=-2.0), clock=clock)
    flow = records(1, seed=80)[0]
    process_message(db, engine, _msg(user, agent, [flow]))
    assert _alerts(db) == []  # 1 flagged flow: no alert ...
    stored = db.scalars(select(Flow).where(Flow.agent_id == agent.id)).all()
    assert [(f.verdict, f.tier) for f in stored] == [("suspicious", "anomaly")]  # ... still flagged

    clock.advance(400)  # the next one is more than 5 min later: still gated
    process_message(db, engine, _msg(user, agent, [flow]))
    assert _alerts(db) == []
    clock.advance(120)  # 2 within 5 min: alert
    process_message(db, engine, _msg(user, agent, [flow]))
    (alert,) = _alerts(db)
    assert alert.kind == "unusual_activity" and alert.severity == "low" and alert.occurrences == 1
    clock.advance(600)  # existing 900 s sliding window: a repeat counts as an occurrence
    process_message(db, engine, _msg(user, agent, [flow, flow]))
    (alert,) = _alerts(db)
    assert alert.occurrences == 3


def test_alert_gate_does_not_delay_rule_or_ml_alerts(db, tenant):
    user, agent = tenant
    flow = records(1, seed=81)[0]
    ml = DetectionEngine(models=fake_bundle([[0.0, 0.95, 0.05]]), clock=FakeClock())
    process_message(db, ml, _msg(user, agent, [flow]))
    assert [a.tier for a in _alerts(db)] == ["ml"]
    db.add(Rule(user_id=user.id, action="deny", field="dst_ip", value=flow["dst_ip"]))
    db.commit()
    process_message(db, DetectionEngine(clock=FakeClock()), _msg(user, agent, [flow]))
    assert sorted(a.tier for a in _alerts(db)) == ["ml", "rules"]
    # Gate disabled (ANOMALY_ALERT_MIN_FLOWS=1): one anomaly flow alerts at once.
    other = {**flow, "src_ip": "192.168.1.99", "dst_ip": "203.0.113.200"}
    eng = DetectionEngine(models=fake_bundle(anomaly_score=-2.0), anomaly_gate_flows=1)
    process_message(db, eng, _msg(user, agent, [other]))
    assert "anomaly" in [a.tier for a in _alerts(db)]


# ------------------------------------------------------------------ M2: version transition
def test_old_iforest_baseline_scores_then_retrains_to_m2(db, session_factory, tenant):
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import FunctionTransformer

    user, agent = tenant
    recs = records(MIN, seed=90)
    add_flows(db, user, agent, recs)
    X = from_flow_records(recs)  # noqa: N806
    old = Pipeline(
        [
            ("asinh", FunctionTransformer(np.arcsinh)),
            ("iforest", IsolationForest(n_estimators=50, random_state=42)),
        ]
    ).fit(X)
    threshold = float(np.quantile(old.score_samples(X), 0.01))
    now = datetime.now(UTC)
    db.add(
        DeviceBaseline(
            agent_id=agent.id,
            user_id=user.id,
            status="active",
            eligible_flows=MIN,
            n_train=MIN,
            threshold=threshold,
            model=dump_model(old),
            feature_version="1",
            trained_at=now,
            version=1,
            algo="iforest",  # what migration 0008 gives pre-existing rows
        )
    )
    db.commit()

    engine = DetectionEngine(baselines=BaselineCache(ttl=0.0))
    cached = engine.baselines.get(db, agent.id)
    assert cached.algo == "iforest" and cached.services is None
    rec = _usual_record(old, threshold, seed=91)
    novel = {**rec, "dst_port": 3306}
    v = engine.score(db, user.id, agent.id, novel)  # old blob: shape only, no novelty check
    assert v.verdict == "benign" and v.reason.startswith("Normal for this device")

    # Fresh (trained 1 min ago) but the wrong algo: retrained once on the next cycle.
    (result,) = run_baseline_cycle(session_factory, settings(), now=now + timedelta(minutes=1))
    row = baseline_row(db, agent)
    assert row.algo == "m2" and row.version == 2 and result.version == 2 and row.services
    assert run_baseline_cycle(session_factory, settings(), now=now + timedelta(minutes=2)) == []
    db.expire_all()
    cached = engine.baselines.get(db, agent.id)
    assert cached.algo == "m2" and (6, 443) in cached.services and cached.version == 2
    v = engine.score(db, user.id, agent.id, novel)
    assert v.verdict == "suspicious" and "TCP port 3306" in v.reason


# ------------------------------------------------------------------ migration 0008
def test_migration_0008_upgrade_downgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'm8.db'}"
    cfg = Config(str(CONSOLE_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, "0007_alert_occurrences")
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO device_baselines (agent_id, user_id, status, eligible_flows, n_train, "
            "feature_version, version) VALUES ('a', 'u', 'active', 600, 600, '1', 3)"
        )
    command.upgrade(cfg, "0008_baseline_v2")
    cols = {c["name"] for c in inspect(engine).get_columns("device_baselines")}
    assert {"algo", "services"} <= cols
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT algo, services FROM device_baselines").one() == (
            "iforest",
            None,
        )
    command.downgrade(cfg, "0007_alert_occurrences")
    cols = {c["name"] for c in inspect(engine).get_columns("device_baselines")}
    assert "algo" not in cols and "services" not in cols
    with engine.connect() as conn:  # data kept
        assert conn.exec_driver_sql("SELECT version FROM device_baselines").scalar() == 3
    command.upgrade(cfg, "head")
    engine.dispose()
