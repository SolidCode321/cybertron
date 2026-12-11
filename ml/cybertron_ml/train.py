"""Train CyberTron's Tier 2 classifier and Tier 3 anomaly detector on CIC-IDS2017.

    python -m cybertron_ml.train --data ml/data --out ml/artifacts --reports ml/reports \
        [--sample-frac F] [--seed 42] [--max-benign-train N]

Produces (docs/CONTRACT.md "Model artifacts"):
  <out>/classifier.joblib   RandomForest or XGBoost (best val macro-F1), predict_proba(X[n,42])
                            column i <-> model_card["classes"][i]
  <out>/anomaly.joblib      Pipeline(arcsinh, IsolationForest) fit on BENIGN; score_samples
  <out>/model_card.json
  <out>/cybertron-model.tar.gz   the three files above at the archive root
  <out>/SHA256SUMS          sha256 of the tarball + the three files (``sha256sum -c`` format),
                            published next to the tarball; deploy/fetch-model.sh verifies it
  <out>/train_meta.json     split parameters + val comparison (used by standalone evaluate)
and the benchmark report in <reports>/ (see cybertron_ml.evaluate).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import platform
import tarfile
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from cybertron_ml.features import FAMILIES, FEATURE_VERSION, FEATURES

log = logging.getLogger(__name__)

MAX_CLASSIFIER_MB = 50.0
FALLBACK_THRESHOLDS = {"malicious": 0.90, "suspicious": 0.60}
# Conservative floors: CIC-IDS2017 is so separable that precision targets are met at very low
# probabilities; live nfstream traffic is out-of-distribution, so never go below these.
FLOOR_MALICIOUS = 0.80
FLOOR_SUSPICIOUS = 0.50
ANOMALY_TARGET_FPR = 0.01
CARD_FILES = ("classifier.joblib", "anomaly.joblib", "model_card.json")


# --- models --------------------------------------------------------------------------------
def make_rf(seed: int, fast: bool):
    from sklearn.ensemble import RandomForestClassifier

    return RandomForestClassifier(
        n_estimators=10 if fast else 100,
        class_weight="balanced_subsample",
        max_depth=30,
        max_leaf_nodes=3000,  # bounds artifact size (<= ~6k nodes per tree)
        min_samples_leaf=1,
        max_features="sqrt",
        n_jobs=-1,
        random_state=seed,
    )


def make_xgb(seed: int, fast: bool, n_classes: int, max_depth: int = 8):
    from xgboost import XGBClassifier

    return XGBClassifier(
        n_estimators=20 if fast else 500,
        max_depth=max_depth,
        learning_rate=0.1,
        tree_method="hist",
        max_bin=256,
        objective="multi:softprob",
        num_class=n_classes,
        eval_metric="mlogloss",
        early_stopping_rounds=None if fast else 25,
        subsample=0.9,
        colsample_bytree=0.8,
        n_jobs=-1,
        random_state=seed,
    )


def make_anomaly(seed: int, fast: bool):
    from sklearn.ensemble import IsolationForest
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import FunctionTransformer

    # arcsinh ~ signed log: compresses heavy-tailed byte/rate/time features, safe for 0 and
    # negatives, and is a plain numpy ufunc (pickles without importing cybertron_ml).
    return Pipeline(
        [
            ("arcsinh", FunctionTransformer(np.arcsinh, validate=False)),
            (
                "iforest",
                IsolationForest(
                    n_estimators=50 if fast else 200,
                    max_samples=512,
                    contamination="auto",
                    n_jobs=1,
                    random_state=seed,
                ),
            ),
        ]
    )


def _dump_size_mb(obj, path: Path) -> float:
    import joblib

    joblib.dump(obj, path, compress=3)
    return path.stat().st_size / 1e6


def _val_scores(clf, X, y_int, n_classes):
    from sklearn.metrics import f1_score

    proba = clf.predict_proba(X)
    pred = proba.argmax(axis=1)
    labels = list(range(n_classes))
    return proba, {
        "macro_f1": float(f1_score(y_int, pred, average="macro", labels=labels, zero_division=0)),
        "weighted_f1": float(
            f1_score(y_int, pred, average="weighted", labels=labels, zero_division=0)
        ),
        "accuracy": float((pred == y_int).mean()),
    }


# --- thresholds ------------------------------------------------------------------------------
def calibrate_thresholds(
    proba: np.ndarray,
    y_int: np.ndarray,
    benign_idx: int,
    target_mal: float = 0.99,
    target_sus: float = 0.90,
    floor_mal: float = FLOOR_MALICIOUS,
    floor_sus: float = FLOOR_SUSPICIOUS,
    min_support: int = 20,
) -> tuple[dict, dict]:
    """Pick the smallest probability threshold whose precision (fraction of real attacks among
    val flows with top class != BENIGN and p >= t) meets the target."""
    top = proba.argmax(axis=1)
    p = proba[np.arange(len(proba)), top]
    att_pred = top != benign_idx
    is_att = y_int != benign_idx
    n_att_pred = int(att_pred.sum())
    grid = np.round(np.concatenate([np.arange(0.30, 0.99, 0.01), [0.99, 0.995, 0.999]]), 3)

    def prec_cov(t):
        sel = att_pred & (p >= t)
        n = int(sel.sum())
        return (float(is_att[sel].mean()) if n else 0.0), n

    def pick(target, lo, hi):
        for t in grid:
            if t < lo - 1e-9 or t > hi + 1e-9:
                continue
            pr, n = prec_cov(t)
            if n >= min_support and pr >= target:
                return float(t)
        return None

    mal = pick(target_mal, floor_mal, 1.0)
    sus = pick(target_sus, floor_sus, mal) if mal is not None else None
    fallback = mal is None or sus is None or n_att_pred < min_support
    if fallback:
        mal, sus = FALLBACK_THRESHOLDS["malicious"], FALLBACK_THRESHOLDS["suspicious"]
    pm, nm = prec_cov(mal)
    ps, ns = prec_cov(sus)
    band = att_pred & (p >= sus) & (p < mal)
    info = {
        "method": "smallest t with val precision >= target among attack-predicted flows",
        "target_precision_malicious": target_mal,
        "target_precision_suspicious": target_sus,
        "floor_malicious": floor_mal,
        "floor_suspicious": floor_sus,
        "fallback_used": bool(fallback),
        "val_attack_predicted_flows": n_att_pred,
        "precision_at_malicious": pm,
        "coverage_at_malicious": nm / n_att_pred if n_att_pred else 0.0,
        "precision_at_suspicious": ps,
        "coverage_at_suspicious": ns / n_att_pred if n_att_pred else 0.0,
        "precision_suspicious_band_only": float(is_att[band].mean()) if band.any() else None,
        "suspicious_band_flows": int(band.sum()),
    }
    return {"malicious": mal, "suspicious": sus}, info


# --- packaging -----------------------------------------------------------------------------
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_sha256sums(out: Path, names: list[str]) -> Path:
    """``SHA256SUMS`` in ``sha256sum`` format (``<hex>  <name>``), the release integrity file."""
    path = out / "SHA256SUMS"
    path.write_text("".join(f"{_sha256(out / n)}  {n}\n" for n in names), encoding="utf-8")
    return path


def write_tarball(out: Path) -> Path:
    tar_path = out / "cybertron-model.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tar:
        for name in CARD_FILES:
            tar.add(out / name, arcname=name)
    write_sha256sums(out, [tar_path.name, *CARD_FILES])
    return tar_path


def model_version(now: datetime) -> str:
    return f"{now:%Y.%m.%d}-1"


# --- main pipeline -------------------------------------------------------------------------
def run(
    data_dir: str | Path | None,
    out_dir: str | Path,
    reports_dir: str | Path,
    *,
    seed: int = 42,
    sample_frac: float | None = None,
    max_benign_train: int | None = None,
    fast: bool = False,
    df=None,
    cache: bool = True,
    latency_iters: tuple[int, int] = (500, 20),
) -> dict:
    """Full pipeline. ``df`` may be a pre-loaded ``data.load_cic``-style frame (tests)."""
    import joblib

    from cybertron_ml.data import prepare
    from cybertron_ml.evaluate import evaluate

    t_start = time.perf_counter()
    out, reports = Path(out_dir), Path(reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    prep = prepare(data_dir, df=df, seed=seed, sample_frac=sample_frac, cache=cache)
    t_data = time.perf_counter() - t_start
    log.info("data ready in %.0fs: %s", t_data, prep.stats["split_sizes"])

    classes = [c for c in FAMILIES if c in set(prep.y_train)]
    cidx = {c: i for i, c in enumerate(classes)}
    benign_idx = cidx["BENIGN"]
    y_tr = np.array([cidx[c] for c in prep.y_train], dtype=np.int32)
    y_va = np.array([cidx[c] for c in prep.y_val], dtype=np.int32)
    X_tr = prep.X_train

    # Optional BENIGN subsampling in TRAIN only (val/test untouched).
    benign_sub = None
    if max_benign_train is not None and (y_tr == benign_idx).sum() > max_benign_train:
        rng = np.random.default_rng(seed)
        b = np.flatnonzero(y_tr == benign_idx)
        keep = np.concatenate([rng.choice(b, max_benign_train, replace=False),
                               np.flatnonzero(y_tr != benign_idx)])  # fmt: skip
        keep.sort()
        X_tr, y_tr = X_tr[keep], y_tr[keep]
        benign_sub = int(max_benign_train)
        log.info("BENIGN subsampled in train to %d (train now %d rows)", benign_sub, len(y_tr))

    comparison: dict = {}
    candidates: dict = {}
    tmp = Path(tempfile.mkdtemp(prefix="cybertron-ml-"))

    # ---- RandomForest ----
    t = time.perf_counter()
    rf = make_rf(seed, fast)
    rf.fit(X_tr, y_tr)
    rf_time = time.perf_counter() - t
    rf.n_jobs = 1  # console scores single batches; joblib thread overhead dominates otherwise
    rf_proba, rf_scores = _val_scores(rf, prep.X_val, y_va, len(classes))
    size = _dump_size_mb(rf, tmp / "rf.joblib")
    while size > MAX_CLASSIFIER_MB and len(rf.estimators_) > 10:
        k = int(len(rf.estimators_) * MAX_CLASSIFIER_MB / size * 0.95)
        log.warning("RF artifact %.1f MB > %.0f MB: keeping %d trees", size, MAX_CLASSIFIER_MB, k)
        rf.estimators_ = rf.estimators_[:k]
        rf.n_estimators = k
        rf_proba, rf_scores = _val_scores(rf, prep.X_val, y_va, len(classes))
        size = _dump_size_mb(rf, tmp / "rf.joblib")
    comparison["random_forest"] = {**rf_scores, "train_seconds": rf_time, "size_mb": size,
                                   "n_trees": len(rf.estimators_)}  # fmt: skip
    candidates["random_forest"] = (rf, rf_proba)
    log.info("RF: %s", comparison["random_forest"])

    # ---- XGBoost ----
    from sklearn.utils.class_weight import compute_sample_weight

    sw = compute_sample_weight("balanced", y_tr)
    depth = 8
    while True:
        t = time.perf_counter()
        xgb = make_xgb(seed, fast, len(classes), max_depth=depth)
        xgb.fit(X_tr, y_tr, sample_weight=sw, eval_set=[(prep.X_val, y_va)], verbose=False)
        xgb_time = time.perf_counter() - t
        xgb.set_params(n_jobs=1)
        size = _dump_size_mb(xgb, tmp / "xgb.joblib")
        if size <= MAX_CLASSIFIER_MB or depth <= 4:
            break
        log.warning("XGB artifact %.1f MB too large, retrying with max_depth=%d", size, depth - 2)
        depth -= 2
    xgb_proba, xgb_scores = _val_scores(xgb, prep.X_val, y_va, len(classes))
    best_it = getattr(xgb, "best_iteration", None)
    comparison["xgboost"] = {**xgb_scores, "train_seconds": xgb_time, "size_mb": size,
                             "max_depth": depth, "best_iteration": best_it}  # fmt: skip
    candidates["xgboost"] = (xgb, xgb_proba)
    log.info("XGB: %s", comparison["xgboost"])

    chosen = max(comparison, key=lambda k: comparison[k]["macro_f1"])
    clf, val_proba = candidates[chosen]
    log.info("selected %s", chosen)
    if comparison[chosen]["size_mb"] > MAX_CLASSIFIER_MB:
        raise RuntimeError(f"classifier artifact exceeds {MAX_CLASSIFIER_MB} MB")

    # ---- thresholds ----
    thresholds, cal = calibrate_thresholds(val_proba, y_va, benign_idx)

    # ---- anomaly (BENIGN train only) ----
    t = time.perf_counter()
    anomaly = make_anomaly(seed, fast)
    X_benign = X_tr[y_tr == benign_idx]
    anomaly.set_params(iforest__max_samples=min(512, len(X_benign)))
    anomaly.fit(X_benign)
    anomaly_time = time.perf_counter() - t
    s_val_benign = anomaly.score_samples(prep.X_val[y_va == benign_idx])
    thresholds["anomaly_score"] = float(np.quantile(s_val_benign, ANOMALY_TARGET_FPR))
    cal["anomaly_val_fpr"] = float((s_val_benign < thresholds["anomaly_score"]).mean())
    cal["anomaly_target_fpr"] = ANOMALY_TARGET_FPR
    log.info("thresholds: %s", thresholds)

    # ---- save ----
    joblib.dump(clf, out / "classifier.joblib", compress=3)
    joblib.dump(anomaly, out / "anomaly.joblib", compress=3)
    now = datetime.now(UTC)
    card = {
        "model_version": model_version(now),
        "feature_version": FEATURE_VERSION,
        "features": list(FEATURES),
        "classes": classes,
        "classifier": chosen,
        "thresholds": {k: round(float(v), 6) for k, v in thresholds.items()},
        "dataset": "CIC-IDS2017 TrafficLabelling",
        "trained_at": now.isoformat(timespec="seconds"),
        "metrics": {},
    }
    (out / "model_card.json").write_text(json.dumps(card, indent=2) + "\n")
    write_tarball(out)

    params = {
        "random_forest": {k: v for k, v in rf.get_params().items()
                          if k in ("n_estimators", "max_depth", "max_leaf_nodes",
                                   "class_weight", "max_features")},
        "xgboost": {k: v for k, v in xgb.get_params().items()
                    if k in ("n_estimators", "max_depth", "learning_rate", "tree_method",
                             "objective", "subsample", "colsample_bytree")},
        "anomaly": {"transform": "arcsinh", "n_estimators": anomaly[-1].n_estimators,
                    "max_samples": anomaly[-1].max_samples},
    }  # fmt: skip
    params["xgboost"]["sample_weight"] = "balanced"
    meta = {
        "training": {
            "seed": seed,
            "sample_frac": sample_frac,
            "benign_train_subsample": benign_sub,
            "train_rows_used": len(y_tr),
            "fast": fast,
            "trained_at": card["trained_at"],
            "platform": f"{platform.system()} {platform.machine()} py{platform.python_version()}",
            "data_seconds": round(t_data, 1),
            "anomaly_train_seconds": round(anomaly_time, 1),
            "params": params,
        },
        "model_comparison_val": comparison,
        "threshold_calibration": cal,
    }

    # ---- evaluate (writes reports), then put the headline metrics in the card ----
    meta["training"]["total_seconds"] = round(time.perf_counter() - t_start, 1)
    m = evaluate(prep, out, reports, train_meta=meta, latency_iters=latency_iters)
    card["metrics"] = {k: round(float(v), 6) for k, v in m["headline"].items()}
    (out / "model_card.json").write_text(json.dumps(card, indent=2) + "\n")
    write_tarball(out)
    meta["training"]["total_seconds"] = round(time.perf_counter() - t_start, 1)
    (out / "train_meta.json").write_text(json.dumps(_jsonable(meta), indent=2) + "\n")
    # refresh sizes (tarball rewritten) in metrics.json / REPORT.md
    m = evaluate_sizes_refresh(m, out, reports, meta)
    log.info("done in %.0fs: %s", meta["training"]["total_seconds"], card["metrics"])
    return {"card": card, "metrics": m, "meta": meta}


def evaluate_sizes_refresh(m: dict, out: Path, reports: Path, meta: dict) -> dict:
    from cybertron_ml.evaluate import _file_mb, _round, render_report

    m["artifact_sizes_mb"] = {p: _file_mb(out / p) for p in m["artifact_sizes_mb"]}
    m["training"] = meta["training"]
    (reports / "metrics.json").write_text(json.dumps(_round(m), indent=2) + "\n")
    (reports / "REPORT.md").write_text(render_report(_round(m)))
    return m


def _jsonable(o):
    if isinstance(o, dict):
        return {k: _jsonable(v) for k, v in o.items()}
    if isinstance(o, list | tuple):
        return [_jsonable(v) for v in o]
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return float(o)
    return o


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Train CyberTron models on CIC-IDS2017")
    ap.add_argument("--data", default="ml/data")
    ap.add_argument("--out", default="ml/artifacts")
    ap.add_argument("--reports", default="ml/reports")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--sample-frac", type=float, default=None)
    ap.add_argument("--max-benign-train", type=int, default=None,
                    help="subsample BENIGN rows in the training split only")  # fmt: skip
    ap.add_argument("--fast", action="store_true", help="tiny models (smoke test)")
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    res = run(
        args.data,
        args.out,
        args.reports,
        seed=args.seed,
        sample_frac=args.sample_frac,
        max_benign_train=args.max_benign_train,
        fast=args.fast,
        cache=not args.no_cache,
    )
    print(json.dumps(res["card"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
