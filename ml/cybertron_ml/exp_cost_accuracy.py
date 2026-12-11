"""E1 — cost vs time vs accuracy of the Tier-2 classifier.

Trains RandomForest and XGBoost at several sizes on the *same* cleaned/deduplicated
CIC-IDS2017 split used for the production model, then measures on the held-out test set:
training time, artifact size, single-flow latency, batch throughput, and accuracy
(macro-F1, attack recall, benign false-positive rate).

    cd ml && .venv/bin/python -m cybertron_ml.exp_cost_accuracy --data data --out reports
"""

from __future__ import annotations

import argparse
import json
import tempfile
import time
from pathlib import Path

import numpy as np

from cybertron_ml.features import FAMILIES


def _metrics(y_true: np.ndarray, y_pred: np.ndarray, benign: int) -> dict:
    from sklearn.metrics import f1_score

    att_t, att_p = y_true != benign, y_pred != benign
    tp = int((att_t & att_p).sum())
    fn = int((att_t & ~att_p).sum())
    fp = int((~att_t & att_p).sum())
    tn = int((~att_t & ~att_p).sum())
    return {
        "macro_f1": float(f1_score(y_true, y_pred, average="macro")),
        "attack_recall": tp / (tp + fn) if tp + fn else 0.0,
        "attack_precision": tp / (tp + fp) if tp + fp else 0.0,
        "benign_fpr": fp / (fp + tn) if fp + tn else 0.0,
    }


def _latency(model, X: np.ndarray, n_single: int = 300, n_batch: int = 30) -> dict:
    rng = np.random.default_rng(0)
    idx = rng.integers(0, len(X), n_single)
    single = []
    for i in idx:
        t = time.perf_counter()
        model.predict_proba(X[i : i + 1])
        single.append(time.perf_counter() - t)
    batch = []
    for _ in range(n_batch):
        b = X[rng.integers(0, len(X), 500)]
        t = time.perf_counter()
        model.predict_proba(b)
        batch.append(time.perf_counter() - t)
    p50_batch = float(np.median(batch))
    return {
        "single_p50_ms": float(np.median(single) * 1000),
        "single_p95_ms": float(np.percentile(single, 95) * 1000),
        "batch500_p50_ms": p50_batch * 1000,
        "flows_per_s": 500 / p50_batch,
    }


def _size_mb(model, tmp: Path) -> float:
    import joblib

    p = tmp / "m.joblib"
    joblib.dump(model, p, compress=3)
    return p.stat().st_size / 1e6


def configs(seed: int):
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier

    for n in (10, 25, 50, 100, 200):
        yield (
            f"RF {n} trees",
            "random_forest",
            n,
            RandomForestClassifier(
                n_estimators=n,
                class_weight="balanced_subsample",
                max_depth=30,
                max_leaf_nodes=3000,
                max_features="sqrt",
                n_jobs=-1,
                random_state=seed,
            ),
        )
    for n in (50, 200, 500):
        yield (
            f"XGB {n} rounds",
            "xgboost",
            n,
            XGBClassifier(
                n_estimators=n,
                max_depth=8,
                learning_rate=0.1,
                tree_method="hist",
                objective="multi:softprob",
                eval_metric="mlogloss",
                subsample=0.9,
                colsample_bytree=0.8,
                n_jobs=-1,
                random_state=seed,
            ),
        )


def run(data_dir: str, out_dir: str, seed: int = 42) -> list[dict]:
    from sklearn.utils.class_weight import compute_sample_weight

    from cybertron_ml.data import prepare

    prep = prepare(data_dir, seed=seed)
    classes = [c for c in FAMILIES if c in set(prep.y_train)]
    cidx = {c: i for i, c in enumerate(classes)}
    benign = cidx["BENIGN"]
    y_tr = np.array([cidx[c] for c in prep.y_train], dtype=np.int32)
    y_te = np.array([cidx[c] for c in prep.y_test], dtype=np.int32)
    sw = compute_sample_weight("balanced", y_tr)
    tmp = Path(tempfile.mkdtemp(prefix="cybertron-e1-"))
    rows = []
    for name, family, size, model in configs(seed):
        t = time.perf_counter()
        if family == "xgboost":
            model.fit(prep.X_train, y_tr, sample_weight=sw, verbose=False)
            model.set_params(n_jobs=1)
        else:
            model.fit(prep.X_train, y_tr)
            model.n_jobs = 1
        train_s = time.perf_counter() - t
        pred = model.predict_proba(prep.X_test).argmax(axis=1)
        row = {
            "model": name,
            "family": family,
            "size_param": size,
            "train_seconds": train_s,
            "artifact_mb": _size_mb(model, tmp),
            **_latency(model, prep.X_test),
            **_metrics(y_te, pred, benign),
        }
        rows.append(row)
        print(json.dumps(row), flush=True)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"seed": seed, "n_train": int(len(y_tr)), "n_test": int(len(y_te)),
            "classes": classes, "cpu_note": "single machine, n_jobs=-1 train / 1 inference"}  # fmt: skip
    (out / "exp_cost_accuracy.json").write_text(json.dumps({"meta": meta, "rows": rows}, indent=2))
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(argv)
    run(a.data, a.out, a.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
