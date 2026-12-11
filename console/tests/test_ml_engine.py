"""Phase 1b: model loading/validation, the Tier 1->2->3 cascade, batch scoring, aggregation."""

import json
import shutil
import uuid

import joblib
import numpy as np
import pytest
import xgboost
from cybertron_ml.features import FEATURES, from_flow_records
from sqlalchemy import func, select

from app.detection.engine import DetectionEngine
from app.detection.models import ModelBundle, load_models
from app.models import Agent, Alert, Flow, Rule, User
from app.worker import process_message
from tests.ml_fixtures import (
    benign_flow,
    build_artifacts,
    card,
    dos_flow,
    novel_flow,
    portscan_flow,
    training_set,
    write_card,
)


@pytest.fixture(scope="module")
def artifacts(tmp_path_factory):
    return build_artifacts(tmp_path_factory.mktemp("models"))


@pytest.fixture
def model_dir(artifacts, tmp_path):
    """A private, mutable copy of the synthetic artifacts."""
    d = tmp_path / "models"
    shutil.copytree(artifacts, d)
    return d


@pytest.fixture
def tenant(db):
    user = User(email="ml@example.com", password_hash="x")
    db.add(user)
    db.flush()
    agent = Agent(user_id=user.id, name="a", key_hash=uuid.uuid4().hex, key_prefix="ctk_x")
    db.add(agent)
    db.commit()
    return user, agent


def _msg(user, agent, flows):
    return {"user_id": str(user.id), "agent_id": str(agent.id), "flows": json.dumps(flows)}


class FakeClassifier:
    """predict_proba returns preset rows; records calls to prove batch vectorisation."""

    def __init__(self, rows):
        self.rows = np.asarray(rows, dtype=float)
        self.calls = []

    def predict_proba(self, X):  # noqa: N803
        self.calls.append(X.shape)
        return np.repeat(self.rows[:1], X.shape[0], axis=0) if len(self.rows) == 1 else self.rows


class FakeAnomaly:
    def __init__(self, score):
        self.score = score
        self.calls = 0

    def score_samples(self, X):  # noqa: N803
        self.calls += 1
        return np.full(X.shape[0], self.score)


def fake_bundle(rows=None, anomaly_score=None, classes=("BENIGN", "DoS", "PortScan")):
    b = ModelBundle(thresholds={"malicious": 0.9, "suspicious": 0.6, "anomaly_score": -0.5})
    if rows is not None:
        b.classifier = FakeClassifier(rows)
        b.classes = list(classes)
        b.benign_index = b.classes.index("BENIGN")
    if anomaly_score is not None:
        b.anomaly = FakeAnomaly(anomaly_score)
    return b


# ------------------------------------------------------------------ loading / validation
def test_load_valid_artifacts(model_dir):
    b = load_models(model_dir)
    assert b.loaded and b.classifier is not None and b.anomaly is not None
    assert b.errors == []
    assert b.classes == ["BENIGN", "DoS", "PortScan"] and b.benign_index == 0
    info = b.info()
    assert info["loaded"] is True and info["model_version"] == "test-1"
    assert info["classifier"] == "random_forest" and info["tiers"] == {"ml": True, "anomaly": True}
    assert set(info["thresholds"]) == {"malicious", "suspicious", "anomaly_score"}


def test_missing_model_dir_is_rules_only_without_errors(tmp_path):
    for d in (None, tmp_path / "nope", tmp_path):
        b = load_models(d)
        assert not b.loaded and b.errors == []
    assert DetectionEngine(model_dir=str(tmp_path)).models.loaded is False


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.update(feature_version="999"),
        lambda c: c.update(features=list(reversed(FEATURES))),
        lambda c: c.update(features=FEATURES[:-1]),
    ],
    ids=["feature_version", "feature_order", "feature_count"],
)
def test_feature_space_mismatch_runs_rules_only(model_dir, mutate, db, tenant):
    data = json.loads((model_dir / "model_card.json").read_text())
    mutate(data)
    write_card(model_dir, data)
    b = load_models(model_dir)
    assert not b.loaded and b.errors
    user, agent = tenant
    engine = DetectionEngine(models=b)
    assert engine.score(db, user.id, agent.id, portscan_flow()).verdict == "unknown"


def test_bad_card_and_corrupt_artifacts_never_crash(model_dir):
    (model_dir / "model_card.json").write_text("{not json")
    assert not load_models(model_dir).loaded
    (model_dir / "model_card.json").unlink()
    b = load_models(model_dir)
    assert not b.loaded and "missing" in b.errors[0]


def test_tiers_load_independently(model_dir):
    (model_dir / "classifier.joblib").write_bytes(b"garbage")
    b = load_models(model_dir)
    assert b.classifier is None and b.anomaly is not None and b.loaded
    assert b.info()["tiers"] == {"ml": False, "anomaly": True}


def test_class_order_mismatch_disables_classifier(model_dir):
    data = json.loads((model_dir / "model_card.json").read_text())
    data["classes"] = ["PortScan", "DoS", "BENIGN"]
    write_card(model_dir, data)
    b = load_models(model_dir)
    assert b.classifier is None and b.anomaly is not None
    data["classes"] = ["BENIGN", "PortScan"]  # wrong count
    write_card(model_dir, data)
    assert load_models(model_dir).classifier is None


def test_xgboost_integer_labels_map_through_card_classes(tmp_path, db, tenant):
    """Probability column i <-> card["classes"][i], even in non-alphabetical order."""
    X, y, _ = training_set()  # noqa: N806
    classes = ["PortScan", "BENIGN", "DoS"]
    y_int = np.asarray([classes.index(lbl) for lbl in y])
    clf = xgboost.XGBClassifier(n_estimators=20, max_depth=3, random_state=0).fit(X, y_int)
    joblib.dump(clf, tmp_path / "classifier.joblib")
    write_card(tmp_path, card(classes, -1.0, classifier="xgboost"))
    b = load_models(tmp_path)
    assert b.classifier is not None and b.anomaly is None and b.benign_index == 1

    user, agent = tenant
    engine = DetectionEngine(models=b)
    v = engine.score(db, user.id, agent.id, portscan_flow())
    assert (v.verdict, v.tier) == ("malicious", "ml") and v.reason.startswith("ML: PortScan")
    v = engine.score(db, user.id, agent.id, dos_flow(3))
    assert v.verdict == "malicious" and "DoS" in v.reason
    v = engine.score(db, user.id, agent.id, benign_flow(5))
    assert (v.verdict, v.tier) == ("benign", "ml") and v.confidence > 0.9


# ------------------------------------------------------------------ cascade precedence
def test_cascade_with_real_synthetic_models(model_dir, db, tenant):
    user, agent = tenant
    engine = DetectionEngine(model_dir=str(model_dir))
    score = lambda f: engine.score(db, user.id, agent.id, f)  # noqa: E731

    v = score(portscan_flow())
    assert (v.verdict, v.tier) == ("malicious", "ml") and v.confidence >= 0.9
    assert v.reason.startswith("ML: PortScan (p=")
    v = score(benign_flow(3))
    assert (v.verdict, v.tier) == ("benign", "ml") and v.confidence >= 0.9

    # Anomaly path: only the anomaly tier is loaded, so the novel flow reaches Tier 3.
    (model_dir / "classifier.joblib").unlink()
    engine = DetectionEngine(model_dir=str(model_dir))
    v = engine.score(db, user.id, agent.id, novel_flow())
    assert (v.verdict, v.tier) == ("suspicious", "anomaly")
    assert v.reason.startswith("Anomaly: unlike normal traffic (score=")
    v = engine.score(db, user.id, agent.id, benign_flow(1))
    assert (v.verdict, v.tier) == ("benign", "anomaly")


def test_rules_beat_models(db, tenant):
    user, agent = tenant
    db.add_all(
        [
            Rule(user_id=user.id, action="allow", field="dst_ip", value="192.168.1.20"),
            Rule(user_id=user.id, action="deny", field="dst_ip", value="203.0.113.7"),
        ]
    )
    db.commit()
    # ML is certain it is PortScan and the user allow-listed the destination: since round 3
    # (CT3-01) the allow only suppresses the alert, the real ML verdict is kept.
    engine = DetectionEngine(models=fake_bundle([[0.0, 0.0, 1.0]], anomaly_score=-9.0))
    v = engine.score(db, user.id, agent.id, portscan_flow())
    assert (v.verdict, v.tier, v.allowed, v.alert) == ("malicious", "ml", True, False)
    # ML says benign, but a deny rule is final.
    engine = DetectionEngine(models=fake_bundle([[1.0, 0.0, 0.0]]))
    v = engine.score(db, user.id, agent.id, benign_flow(dst_ip="203.0.113.7"))
    assert (v.verdict, v.tier, v.confidence) == ("malicious", "rules", 1.0)
    assert engine.model_tiers.bundle.classifier.calls == []  # Tier 1 decided, no inference


@pytest.mark.parametrize(
    ("row", "anomaly", "expected"),
    [
        ([0.02, 0.95, 0.03], None, ("malicious", "ml", 0.95, "ML: DoS (p=0.95)")),
        ([0.25, 0.71, 0.04], None, ("suspicious", "ml", 0.71, "ML: possible DoS (p=0.71)")),
        ([0.45, 0.10, 0.45], None, ("benign", "ml", 0.45, "ML: benign (p=0.45)")),
        ([0.80, 0.10, 0.10], None, ("benign", "ml", 0.80, "ML: benign (p=0.80)")),
        # uncertain classifier -> anomaly tier decides
        ([0.45, 0.10, 0.45], -0.8, ("suspicious", "anomaly", None, "Anomaly: unlike normal")),
        ([0.45, 0.10, 0.45], -0.1, ("benign", "ml", 0.45, "ML: benign")),
        # a confident ML verdict wins over the anomaly tier
        ([0.0, 0.0, 1.0], -0.8, ("malicious", "ml", 1.0, "ML: PortScan (p=1.00)")),
    ],
)
def test_cascade_thresholds(db, tenant, row, anomaly, expected):
    user, agent = tenant
    engine = DetectionEngine(models=fake_bundle([row], anomaly_score=anomaly))
    v = engine.score(db, user.id, agent.id, benign_flow())
    verdict, tier, conf, reason = expected
    assert (v.verdict, v.tier) == (verdict, tier)
    if conf is not None:
        assert v.confidence == pytest.approx(conf)
    else:
        assert 0.5 <= v.confidence <= 0.99
    assert v.reason.startswith(reason)


def test_unknown_when_no_models(db, tenant):
    user, agent = tenant
    v = DetectionEngine().score(db, user.id, agent.id, benign_flow())
    assert (v.verdict, v.confidence) == ("unknown", 0.0)


# ------------------------------------------------------------------ worker batch scoring
def test_process_message_batch_scores_in_one_call(model_dir, db, tenant):
    user, agent = tenant
    db.add(Rule(user_id=user.id, action="deny", field="dst_ip", value="203.0.113.66"))
    db.commit()
    engine = DetectionEngine(model_dir=str(model_dir))
    real = engine.models.classifier
    calls = []

    class Spy:
        def predict_proba(self, X):  # noqa: N803
            calls.append(X.shape)
            return real.predict_proba(X)

    engine.models.classifier = Spy()
    flows = (
        [benign_flow(i) for i in range(5)]
        + [portscan_flow(0)]
        + [dos_flow(1, src_ip="10.9.9.9")]
        + [benign_flow(9, dst_ip="203.0.113.66")]
    )
    result = process_message(db, engine, _msg(user, agent, flows))
    assert result == {"flows": 8, "alerts": 3}
    assert calls == [(7, len(FEATURES))]  # one vectorised call; the deny-rule flow skipped it

    rows = db.scalars(select(Flow).order_by(Flow.id)).all()
    assert [r.verdict for r in rows] == ["benign"] * 5 + ["malicious"] * 3
    assert [r.tier for r in rows] == ["ml"] * 7 + ["rules"]
    alerts = {a.reason.split(" (")[0]: a for a in db.scalars(select(Alert)).all()}
    assert set(alerts) == {"ML: PortScan", "ML: DoS", "Matched user deny rule dst_ip=203.0.113.66"}
    assert all(a.severity == "high" and a.flow_id is not None for a in alerts.values())
    assert alerts["ML: PortScan"].tier == "ml" and alerts["ML: PortScan"].src_ip == "10.0.0.66"


def test_features_built_by_cybertron_ml(model_dir, db, tenant):
    user, agent = tenant
    engine = DetectionEngine(model_dir=str(model_dir))
    seen = []
    real = engine.models.classifier

    class Spy:
        def predict_proba(self, X):  # noqa: N803
            seen.append(X)
            return real.predict_proba(X)

    engine.models.classifier = Spy()
    flows = [benign_flow(1), portscan_flow(2)]
    engine.score_batch(db, user.id, agent.id, flows)
    np.testing.assert_array_equal(seen[0], from_flow_records(flows))


def test_broken_model_at_runtime_falls_back(db, tenant):
    class Boom:
        def predict_proba(self, X):  # noqa: N803
            raise RuntimeError("boom")

    user, agent = tenant
    b = fake_bundle([[1.0, 0.0, 0.0]])
    b.classifier = Boom()
    engine = DetectionEngine(models=b)
    result = process_message(db, engine, _msg(user, agent, [benign_flow(), benign_flow(1)]))
    assert result == {"flows": 2, "alerts": 0}
    assert {f.verdict for f in db.scalars(select(Flow)).all()} == {"unknown"}


class FakeClock:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


# ------------------------------------------------------------------ alert aggregation
def test_alert_aggregation(db, tenant):
    # Windows use the console's receive time (DG-3): time is moved with an injected clock.
    clock = FakeClock()
    user, agent = tenant
    engine = DetectionEngine(models=fake_bundle([[0.0, 0.03, 0.97]]), clock=clock)
    base = 1_733_800_000_000
    burst = [portscan_flow(i, flow_start_ms=base + i * 1000) for i in range(30)]
    r1 = process_message(db, engine, _msg(user, agent, burst[:15]))
    clock.advance(15)
    r2 = process_message(db, engine, _msg(user, agent, burst[15:]))
    assert (r1, r2) == ({"flows": 15, "alerts": 1}, {"flows": 15, "alerts": 0})
    malicious = db.scalar(select(func.count()).select_from(Flow).where(Flow.verdict == "malicious"))
    assert malicious == 30  # every flow keeps its verdict
    assert db.scalar(select(Alert)).occurrences == 30  # v2: repeats are counted

    # different destination -> its own alert
    clock.advance(16)
    r = process_message(db, engine, _msg(user, agent, [portscan_flow(100, dst_ip="192.168.1.21")]))
    assert r["alerts"] == 1
    # same key, 5 min after its last occurrence -> new alert
    clock.advance(300)
    r = process_message(db, engine, _msg(user, agent, [portscan_flow(101)]))
    assert r["alerts"] == 1
    assert db.scalar(select(func.count()).select_from(Alert)) == 3
    assert {a.severity for a in db.scalars(select(Alert)).all()} == {"high"}


def test_suspicious_alerts_are_medium_and_per_family(db, tenant):
    user, agent = tenant
    engine = DetectionEngine(models=fake_bundle([[0.3, 0.0, 0.7]]))
    r = process_message(db, engine, _msg(user, agent, [portscan_flow(i) for i in range(5)]))
    assert r == {"flows": 5, "alerts": 1}
    a = db.scalar(select(Alert))
    assert (a.severity, a.verdict, a.tier) == ("medium", "suspicious", "ml")


def test_anomaly_alerts_grouped_per_source_and_low_severity():
    from app.detection.engine import AlertAggregator, Verdict

    agg = AlertAggregator(window_s=300, anomaly_window_s=900)
    v = Verdict(
        verdict="suspicious",
        confidence=0.6,
        reason="Anomaly",
        tier="anomaly",
        alert=True,
        key="anomaly",
        kind="unusual_activity",
    )
    base = {"src_ip": "10.0.0.5"}
    # Many destinations from one source, one per 10 s for ~8 min -> one alert.
    admitted = [
        agg.admit("a1", {**base, "dst_ip": f"1.1.1.{i}"}, v, now=1_000.0 + i * 10)
        for i in range(50)
    ]
    assert admitted.count(True) == 1
    assert admitted[:2] == [False, True]  # alert gate: the 2nd flagged flow in 5 min opens it
    # A different source still alerts; 15 min after the last one the same source alerts again
    # (each time once the gate's 2nd flagged flow arrives).
    other = {**base, "src_ip": "10.0.0.6", "dst_ip": "1.1.1.1"}
    assert not agg.admit("a1", other, v, now=1_500.0)
    assert agg.admit("a1", other, v, now=1_510.0)
    assert not agg.admit("a1", {**base, "dst_ip": "1.1.1.1"}, v, now=1_490.0 + 901)
    assert agg.admit("a1", {**base, "dst_ip": "1.1.1.2"}, v, now=1_490.0 + 902)
