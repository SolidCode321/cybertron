import hashlib
import json
import tarfile

import joblib
import numpy as np

from cybertron_ml.features import FEATURE_VERSION, FEATURES, from_flow_records
from cybertron_ml.train import FALLBACK_THRESHOLDS, calibrate_thresholds, run


def test_train_end_to_end(cic_dir, tmp_path):
    out, rep = tmp_path / "artifacts", tmp_path / "reports"
    res = run(cic_dir, out, rep, seed=0, fast=True, cache=False, latency_iters=(5, 2))
    card = json.loads((out / "model_card.json").read_text())
    assert card["features"] == FEATURES
    assert card["feature_version"] == FEATURE_VERSION
    assert card["classes"][0] == "BENIGN"
    assert card["classifier"] in {"random_forest", "xgboost"}
    assert set(card["thresholds"]) == {"malicious", "suspicious", "anomaly_score"}
    assert set(card["metrics"]) == {
        "macro_f1", "attack_recall", "benign_fpr", "novel_detection_rate",
    }  # fmt: skip
    assert card == res["card"]

    clf = joblib.load(out / "classifier.joblib")
    anomaly = joblib.load(out / "anomaly.joblib")
    X = from_flow_records([{"src2dst_packets": 3, "duration_ms": 5}, {}])
    proba = clf.predict_proba(X)
    assert proba.shape == (2, len(card["classes"]))
    np.testing.assert_allclose(proba.sum(axis=1), 1.0, rtol=1e-5)
    assert anomaly.score_samples(X).shape == (2,)

    with tarfile.open(out / "cybertron-model.tar.gz") as tar:
        assert sorted(tar.getnames()) == ["anomaly.joblib", "classifier.joblib", "model_card.json"]
    # CT-05: release integrity file next to the tarball, sha256sum format
    sums = dict(
        reversed(line.split("  ", 1)) for line in (out / "SHA256SUMS").read_text().splitlines()
    )
    assert set(sums) == {
        "cybertron-model.tar.gz", "classifier.joblib", "anomaly.joblib", "model_card.json",
    }  # fmt: skip
    for name, digest in sums.items():
        assert digest == hashlib.sha256((out / name).read_bytes()).hexdigest()
    for f in ("metrics.json", "REPORT.md", "confusion_matrix.png", "confusion_matrix_counts.png"):
        assert (rep / f).exists()
    m = json.loads((rep / "metrics.json").read_text())
    assert m["test"]["macro_f1"] > 0.8  # synthetic families are well separated
    assert m["novel"]["n"] == 8


def test_calibrate_thresholds_meets_target():
    rng = np.random.default_rng(0)
    n = 2000
    y = rng.integers(0, 3, n)
    proba = np.full((n, 3), 0.05)
    proba[np.arange(n), y] = 0.9
    proba /= proba.sum(axis=1, keepdims=True)
    th, info = calibrate_thresholds(proba, y, benign_idx=0)
    assert not info["fallback_used"]
    assert th["suspicious"] <= th["malicious"]
    assert info["precision_at_malicious"] >= 0.99


def test_calibrate_thresholds_fallback_when_degenerate():
    y = np.zeros(100, dtype=int)
    proba = np.tile([0.1, 0.9], (100, 1))  # everything predicted attack, all benign
    th, info = calibrate_thresholds(proba, y, benign_idx=0)
    assert info["fallback_used"]
    assert th == FALLBACK_THRESHOLDS
