"""Tiny synthetic model artifacts (same file layout + card format as the real training)."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
from cybertron_ml.features import FEATURE_VERSION, FEATURES, from_flow_records
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from tests.conftest import make_flow

THRESHOLDS = {"malicious": 0.90, "suspicious": 0.60}


def benign_flow(i: int = 0, **kw) -> dict:
    f = make_flow(
        src_port=40000 + i,
        src2dst_packets=6 + i % 3,
        dst2src_packets=6 + i % 2,
        src2dst_bytes=900 + 13 * (i % 7),
        dst2src_bytes=3300 + 17 * (i % 5),
        duration_ms=1200 + 11 * (i % 9),
        features={
            "bidirectional_mean_ps": 350.0 + i % 4,
            "bidirectional_max_ps": 1400.0,
            "bidirectional_syn_packets": 1,
            "bidirectional_ack_packets": 11,
            "bidirectional_mean_piat_ms": 100.0 + i % 6,
        },
    )
    f.update(kw)
    return f


def portscan_flow(i: int = 0, **kw) -> dict:
    f = make_flow(
        src_ip="10.0.0.66",
        dst_ip="192.168.1.20",
        src_port=50000 + i,
        dst_port=22,
        bidirectional_packets=2,
        bidirectional_bytes=0,
        src2dst_packets=1,
        dst2src_packets=1,
        src2dst_bytes=0,
        dst2src_bytes=0,
        duration_ms=0,
        features={"bidirectional_syn_packets": 1, "bidirectional_rst_packets": 1},
    )
    f.update(kw)
    return f


def dos_flow(i: int = 0, **kw) -> dict:
    f = make_flow(
        src_port=30000 + i,
        dst_port=80,
        src2dst_packets=900 + i,
        dst2src_packets=10,
        src2dst_bytes=90000 + 100 * i,
        dst2src_bytes=500,
        duration_ms=5000,
        features={"bidirectional_psh_packets": 400, "bidirectional_mean_piat_ms": 5.0},
    )
    f.update(kw)
    return f


def novel_flow(**kw) -> dict:
    """Far outside the benign training distribution (for the anomaly tier)."""
    f = make_flow(
        src_ip="192.168.1.10",
        dst_ip="198.51.100.99",
        dst_port=31337,
        src2dst_packets=250_000,
        dst2src_packets=3,
        src2dst_bytes=900_000_000,
        dst2src_bytes=7,
        duration_ms=50_000_000,
        features={"bidirectional_urg_packets": 999, "bidirectional_max_piat_ms": 9e6},
    )
    f.update(kw)
    return f


def training_set() -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    flows, labels = [], []
    for i in range(60):
        flows.append(benign_flow(i))
        labels.append("BENIGN")
        flows.append(portscan_flow(i))
        labels.append("PortScan")
        flows.append(dos_flow(i))
        labels.append("DoS")
    X = from_flow_records(flows)  # noqa: N806
    benign_X = from_flow_records([benign_flow(i) for i in range(200)])  # noqa: N806
    return X, np.asarray(labels), benign_X


def card(classes: list[str], anomaly_score: float, classifier: str = "random_forest") -> dict:
    return {
        "model_version": "test-1",
        "feature_version": FEATURE_VERSION,
        "features": list(FEATURES),
        "classes": classes,
        "classifier": classifier,
        "thresholds": {**THRESHOLDS, "anomaly_score": anomaly_score},
        "dataset": "synthetic",
        "trained_at": "2026-12-10T00:00:00Z",
        "metrics": {"macro_f1": 1.0},
    }


def build_artifacts(out: Path) -> Path:
    """RandomForest (string classes) + IsolationForest + card into ``out``."""
    X, y, benign_X = training_set()  # noqa: N806
    clf = RandomForestClassifier(n_estimators=20, random_state=0).fit(X, y)
    iso = IsolationForest(n_estimators=50, random_state=0).fit(benign_X)
    # Threshold just below the least normal benign training flow -> benign never anomalous.
    threshold = float(iso.score_samples(benign_X).min()) - 0.02
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, out / "classifier.joblib")
    joblib.dump(iso, out / "anomaly.joblib")
    write_card(out, card(list(clf.classes_), threshold))
    return out


def write_card(out: Path, data: dict) -> None:
    (out / "model_card.json").write_text(json.dumps(data), encoding="utf-8")
