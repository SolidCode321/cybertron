"""Benchmark of trained CyberTron models on the held-out CIC-IDS2017 test + novel sets.

Called by ``train`` (in-memory data) or standalone::

    python -m cybertron_ml.evaluate --artifacts ml/artifacts --data ml/data --reports ml/reports

Standalone mode rebuilds the exact test split from ``<artifacts>/train_meta.json`` (seed,
sample fraction) and reuses the validation-time model comparison stored there.

Writes ``metrics.json``, ``REPORT.md``, ``confusion_matrix.png``,
``confusion_matrix_counts.png`` and ``pr_curves.png`` into the reports directory.
"""

from __future__ import annotations

import argparse
import json
import logging
import time
from pathlib import Path

import numpy as np

from cybertron_ml.features import BASE_FEATURES, FEATURES, from_flow_records

log = logging.getLogger(__name__)

BENIGN = "BENIGN"
ARTIFACT_FILES = ("classifier.joblib", "anomaly.joblib", "model_card.json")
# FlowRecord keys the contract puts at the top level; every other agent key goes into
# rec["features"] (from_flow_record looks in both places).
_TOP_LEVEL_KEYS = {
    "duration_ms",
    "protocol",
    "src2dst_packets",
    "dst2src_packets",
    "src2dst_bytes",
    "dst2src_bytes",
}


# --- cascade (mirrors docs/CONTRACT.md "Engine cascade", Tier 2 -> Tier 3) -----------------
def cascade(proba: np.ndarray, classes: list[str], scores: np.ndarray, thresholds: dict):
    """Return (verdict, tier) arrays: verdict in {malicious, suspicious, benign},
    tier in {ml, anomaly}. Tier 1 rules are not part of the offline benchmark."""
    benign_idx = classes.index(BENIGN)
    top = proba.argmax(axis=1)
    p = proba[np.arange(len(proba)), top]
    is_att = top != benign_idx
    verdict = np.full(len(proba), "benign", dtype=object)
    tier = np.full(len(proba), "ml", dtype=object)
    mal = is_att & (p >= thresholds["malicious"])
    sus = is_att & ~mal & (p >= thresholds["suspicious"])
    verdict[mal] = "malicious"
    verdict[sus] = "suspicious"
    rest = ~(mal | sus)
    anom = rest & (scores < thresholds["anomaly_score"])
    verdict[anom] = "suspicious"
    tier[anom] = "anomaly"
    return verdict, tier


# --- helpers -------------------------------------------------------------------------------
def canonical_to_flow_record(row: np.ndarray, t0_ms: int = 1_733_800_000_000) -> dict:
    """Inverse of features.from_flow_record for a canonical row (used for latency tests)."""
    vals = dict(zip(FEATURES, row, strict=True))
    rec: dict = {"features": {}}
    for name, _cic, key, scale in BASE_FEATURES:
        v = float(vals[name]) / scale
        if key in _TOP_LEVEL_KEYS:
            rec[key] = v
        else:
            rec["features"][key] = v
    dur_ms = int(round(rec["duration_ms"]))
    rec.update(
        {
            "flow_start_ms": t0_ms,
            "flow_end_ms": t0_ms + dur_ms,
            "src_ip": "192.168.1.10",
            "src_port": 51544,
            "dst_ip": "93.184.216.34",
            "dst_port": 443,
            "protocol": int(vals["protocol"]),
            "ip_version": 4,
            "bidirectional_packets": int(vals["total_packets"]),
            "bidirectional_bytes": int(vals["total_bytes"]),
        }
    )
    return rec


def _file_mb(p: Path) -> float:
    return round(p.stat().st_size / 1e6, 3) if p.exists() else 0.0


def measure_latency(clf, anomaly, X_pool: np.ndarray, single_iters=500, batch_iters=20, seed=0):
    """Console path: FlowRecord dicts -> from_flow_records -> predict_proba + score_samples."""
    rng = np.random.default_rng(seed)
    idx = rng.choice(len(X_pool), size=min(len(X_pool), 2000), replace=len(X_pool) < 2000)
    recs = [canonical_to_flow_record(X_pool[i]) for i in idx]

    # warm-up
    Xw = from_flow_records(recs[:10])
    clf.predict_proba(Xw)
    anomaly.score_samples(Xw)

    single = []
    for i in range(single_iters):
        r = recs[i % len(recs)]
        t = time.perf_counter()
        X = from_flow_records([r])
        clf.predict_proba(X)
        anomaly.score_samples(X)
        single.append(time.perf_counter() - t)
    single_ms = np.array(single) * 1e3

    bs = 500
    tot, feat, cls, ano = [], [], [], []
    for i in range(batch_iters):
        start = (i * bs) % max(1, len(recs) - bs)
        batch = recs[start : start + bs]
        t0 = time.perf_counter()
        X = from_flow_records(batch)
        t1 = time.perf_counter()
        clf.predict_proba(X)
        t2 = time.perf_counter()
        anomaly.score_samples(X)
        t3 = time.perf_counter()
        tot.append(t3 - t0)
        feat.append(t1 - t0)
        cls.append(t2 - t1)
        ano.append(t3 - t2)
    med = float(np.median(tot))
    return {
        "single_flow_ms_p50": round(float(np.percentile(single_ms, 50)), 3),
        "single_flow_ms_p95": round(float(np.percentile(single_ms, 95)), 3),
        "single_flow_iterations": single_iters,
        "batch_size": bs,
        "batch_ms_p50": round(med * 1e3, 2),
        "batch_ms_p95": round(float(np.percentile(tot, 95)) * 1e3, 2),
        "batch_breakdown_ms_p50": {
            "features": round(float(np.median(feat)) * 1e3, 2),
            "classifier": round(float(np.median(cls)) * 1e3, 2),
            "anomaly": round(float(np.median(ano)) * 1e3, 2),
        },
        "throughput_flows_per_s": int(bs / med) if med > 0 else None,
        "batch_iterations": batch_iters,
    }


def _prf(y_true_bin: np.ndarray, y_pred_bin: np.ndarray) -> dict:
    tp = int((y_true_bin & y_pred_bin).sum())
    fp = int((~y_true_bin & y_pred_bin).sum())
    fn = int((y_true_bin & ~y_pred_bin).sum())
    tn = int((~y_true_bin & ~y_pred_bin).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "fpr": fpr,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


# --- main evaluation -----------------------------------------------------------------------
def evaluate(
    prep,
    artifacts_dir: str | Path,
    reports_dir: str | Path,
    train_meta: dict | None = None,
    latency_iters: tuple[int, int] = (500, 20),
) -> dict:
    """Evaluate the artifacts in ``artifacts_dir`` on ``prep`` (a ``data.Prepared``)."""
    import joblib
    from sklearn.metrics import (
        classification_report,
        confusion_matrix,
        f1_score,
    )

    artifacts_dir, reports_dir = Path(artifacts_dir), Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    card = json.loads((artifacts_dir / "model_card.json").read_text())
    if card["features"] != FEATURES:
        raise ValueError("model_card features differ from cybertron_ml.features.FEATURES")
    clf = joblib.load(artifacts_dir / "classifier.joblib")
    anomaly = joblib.load(artifacts_dir / "anomaly.joblib")
    classes: list[str] = card["classes"]
    th = card["thresholds"]
    train_meta = train_meta or {}
    m: dict = {
        "model_version": card["model_version"],
        "feature_version": card["feature_version"],
        "classifier": card["classifier"],
        "classes": classes,
        "class_order_semantics": "predict_proba column i <-> model_card.classes[i]",
        "thresholds": th,
        "threshold_calibration": train_meta.get("threshold_calibration"),
        "dataset": prep.stats,
        "training": train_meta.get("training"),
        "model_comparison_val": train_meta.get("model_comparison_val"),
    }

    # ---- Tier 2 on test (argmax) ----
    t = time.perf_counter()
    proba = clf.predict_proba(prep.X_test)
    t_pred = time.perf_counter() - t
    if proba.shape[1] != len(classes):
        raise ValueError("predict_proba column count != len(card.classes)")
    pred = np.asarray(classes, dtype=object)[proba.argmax(axis=1)].astype(str)
    y = prep.y_test
    rep = classification_report(y, pred, labels=classes, output_dict=True, zero_division=0)
    per_class = {
        c: {k: rep[c][k] for k in ("precision", "recall", "f1-score", "support")} for c in classes
    }
    cm = confusion_matrix(y, pred, labels=classes)
    binary = _prf(y != BENIGN, pred != BENIGN)
    m["test"] = {
        "n": len(y),
        "per_class": per_class,
        "macro_f1": float(f1_score(y, pred, average="macro", labels=classes, zero_division=0)),
        "weighted_f1": float(
            f1_score(y, pred, average="weighted", labels=classes, zero_division=0)
        ),
        "accuracy": float((pred == y).mean()),
        "binary_attack_vs_benign": binary,
        "benign_fpr": binary["fpr"],
        "confusion_matrix": {"labels": classes, "counts": cm.tolist()},
        "bulk_predict_seconds": round(t_pred, 2),
    }

    # ---- full cascade on test ----
    scores = anomaly.score_samples(prep.X_test)
    verdict, tier = cascade(proba, classes, scores, th)
    flagged = verdict != "benign"
    is_att = y != BENIGN
    casc = _prf(is_att, flagged)
    fam_recall = {}
    for c in classes:
        if c == BENIGN:
            continue
        sel = y == c
        fam_recall[c] = {
            "n": int(sel.sum()),
            "flagged": float(flagged[sel].mean()) if sel.any() else 0.0,
            "malicious": float((verdict[sel] == "malicious").mean()) if sel.any() else 0.0,
        }
    m["cascade_test"] = {
        "counts": {v: int((verdict == v).sum()) for v in ("malicious", "suspicious", "benign")},
        "suspicious_by_tier": {
            "ml": int(((verdict == "suspicious") & (tier == "ml")).sum()),
            "anomaly": int(((verdict == "suspicious") & (tier == "anomaly")).sum()),
        },
        "benign_flows": {
            v: int(((verdict == v) & ~is_att).sum()) for v in ("malicious", "suspicious", "benign")
        },
        "attack_flows": {
            v: int(((verdict == v) & is_att).sum()) for v in ("malicious", "suspicious", "benign")
        },
        "attack_recall": casc["recall"],
        "alert_precision": casc["precision"],
        "benign_fpr": casc["fpr"],
        "benign_fpr_malicious_only": float((verdict[~is_att] == "malicious").mean()),
        "per_family": fam_recall,
        "anomaly_recall_on_attacks_missed_by_tier2": None,
    }
    t2_flag = (verdict == "malicious") | ((verdict == "suspicious") & (tier == "ml"))
    missed = is_att & ~t2_flag
    if missed.any():
        m["cascade_test"]["anomaly_recall_on_attacks_missed_by_tier2"] = float(
            (scores[missed] < th["anomaly_score"]).mean()
        )
    m["anomaly_test"] = {
        "benign_fpr": float((scores[~is_att] < th["anomaly_score"]).mean()),
        "attack_recall_standalone": float((scores[is_att] < th["anomaly_score"]).mean()),
    }

    # ---- novel attacks (Heartbleed / Infiltration, never seen in training) ----
    if len(prep.X_novel):
        pn = clf.predict_proba(prep.X_novel)
        sn = anomaly.score_samples(prep.X_novel)
        vn, tn = cascade(pn, classes, sn, th)
        topn = np.asarray(classes, dtype=object)[pn.argmax(axis=1)]
        any_att = topn != BENIGN
        per_label = {}
        for lab in sorted(set(prep.novel_labels)):
            s = prep.novel_labels == lab
            per_label[lab] = {
                "n": int(s.sum()),
                "tier2_top_class_attack": float(any_att[s].mean()),
                "tier2_at_thresholds": float(((vn != "benign") & (tn == "ml"))[s].mean()),
                "tier3_anomaly": float((sn[s] < th["anomaly_score"]).mean()),
                "cascade_flagged": float((vn[s] != "benign").mean()),
                "tier2_predicted_classes": {
                    k: int(v) for k, v in zip(*np.unique(topn[s], return_counts=True), strict=True)
                },
            }
        m["novel"] = {
            "n": len(prep.X_novel),
            "n_unique": prep.stats.get("novel_unique_rows"),
            "tier2_top_class_attack": float(any_att.mean()),
            "tier2_at_thresholds": float(((vn != "benign") & (tn == "ml")).mean()),
            "tier3_anomaly": float((sn < th["anomaly_score"]).mean()),
            "cascade_flagged": float((vn != "benign").mean()),
            "per_label": per_label,
        }
    else:
        m["novel"] = {"n": 0}

    # ---- latency (console path) ----
    m["latency"] = measure_latency(
        clf, anomaly, prep.X_test, single_iters=latency_iters[0], batch_iters=latency_iters[1]
    )
    m["latency"]["note"] = (
        "Measured through features.from_flow_records on synthetic FlowRecord dicts "
        "(built from test rows) + classifier.predict_proba + anomaly.score_samples, "
        "single process, as the console worker runs it."
    )

    # ---- artifact sizes + importances ----
    m["artifact_sizes_mb"] = {
        p: _file_mb(artifacts_dir / p)
        for p in (*ARTIFACT_FILES, "cybertron-model.tar.gz")
    }
    imp = getattr(clf, "feature_importances_", None)
    if imp is not None:
        order = np.argsort(imp)[::-1][:15]
        m["feature_importances_top15"] = [[FEATURES[i], float(imp[i])] for i in order]
        m["feature_importance_type"] = (
            "gain (xgboost)" if card["classifier"] == "xgboost" else "mean decrease in impurity"
        )

    m["headline"] = {
        "macro_f1": m["test"]["macro_f1"],
        "attack_recall": m["cascade_test"]["attack_recall"],
        "benign_fpr": m["cascade_test"]["benign_fpr"],
        "novel_detection_rate": m["novel"].get("cascade_flagged", 0.0),
    }

    _plots(cm, classes, y, proba, reports_dir)
    (reports_dir / "metrics.json").write_text(json.dumps(_round(m), indent=2) + "\n")
    (reports_dir / "REPORT.md").write_text(render_report(_round(m)))
    log.info("reports written to %s", reports_dir)
    return m


def _round(o, nd=6):
    if isinstance(o, float):
        return round(o, nd)
    if isinstance(o, dict):
        return {k: _round(v, nd) for k, v in o.items()}
    if isinstance(o, list | tuple):
        return [_round(v, nd) for v in o]
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return round(float(o), nd)
    return o


# --- plots -----------------------------------------------------------------------------------
def _plots(cm: np.ndarray, classes: list[str], y: np.ndarray, proba: np.ndarray, out: Path):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import LogNorm
    from sklearn.metrics import average_precision_score, precision_recall_curve

    n = len(classes)
    row = cm.sum(axis=1, keepdims=True)
    norm = np.divide(cm, row, out=np.zeros_like(cm, dtype=float), where=row > 0)

    for fname, data, title, fmt in (
        ("confusion_matrix.png", norm, "Confusion matrix (row-normalised = recall)", "{:.3f}"),
        ("confusion_matrix_counts.png", cm, "Confusion matrix (counts, log colour)", "{:d}"),
    ):
        fig, ax = plt.subplots(figsize=(1.1 * n + 2.5, 1.0 * n + 2))
        if fmt == "{:d}":
            im = ax.imshow(np.maximum(data, 1), cmap="Blues", norm=LogNorm(vmin=1))
        else:
            im = ax.imshow(data, cmap="Blues", vmin=0, vmax=1)
        fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
        ax.set_xticks(range(n), classes, rotation=40, ha="right")
        ax.set_yticks(range(n), classes)
        ax.set_xlabel("Predicted family")
        ax.set_ylabel("True family")
        ax.set_title(title)
        hi = data.max() if data.size else 1
        for i in range(n):
            for j in range(n):
                v = data[i, j]
                txt = fmt.format(int(v)) if fmt == "{:d}" else fmt.format(v)
                dark = (v > 0.5) if fmt != "{:d}" else (v > hi ** 0.5 * 4)
                ax.text(
                    j, i, txt, ha="center", va="center", fontsize=8,
                    color="white" if dark else "black",
                )  # fmt: skip
        fig.tight_layout()
        fig.savefig(out / fname, dpi=110)
        plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 5.5))
    for i, c in enumerate(classes):
        yt = y == c
        if c == BENIGN or not yt.any():
            continue
        p, r, _ = precision_recall_curve(yt, proba[:, i])
        ap = average_precision_score(yt, proba[:, i])
        ax.plot(r, p, lw=1.2, label=f"{c} (AP={ap:.3f})")
    bi = classes.index(BENIGN)
    yt = y != BENIGN
    p, r, _ = precision_recall_curve(yt, 1 - proba[:, bi])
    ap = average_precision_score(yt, 1 - proba[:, bi])
    ax.plot(r, p, lw=2.2, color="black", label=f"any attack vs BENIGN (AP={ap:.3f})")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_xlim(0, 1.01)
    ax.set_ylim(0, 1.01)
    ax.set_title("Precision-recall on test (one-vs-rest)")
    ax.grid(alpha=0.3)
    ax.legend(fontsize=8, loc="lower left")
    fig.tight_layout()
    fig.savefig(out / "pr_curves.png", dpi=110)
    plt.close(fig)


# --- markdown report ---------------------------------------------------------------------
def _pct(x) -> str:
    return "n/a" if x is None else f"{100 * x:.2f}%"


def _f(x, nd=4) -> str:
    return "n/a" if x is None else f"{x:.{nd}f}"


def render_report(m: dict) -> str:
    ds = m["dataset"]
    dd = ds.get("dedup", {})
    th = m["thresholds"]
    te = m["test"]
    ca = m["cascade_test"]
    nv = m["novel"]
    lat = m["latency"]
    tr = m.get("training") or {}
    L: list[str] = []
    a = L.append

    a("# CyberTron — Phase 1b detection benchmark (CIC-IDS2017)\n")
    a(
        f"Model `{m['model_version']}` · classifier **{m['classifier']}** · "
        f"feature_version `{m['feature_version']}` ({len(FEATURES)} features) · "
        f"generated by `python -m cybertron_ml.train` / `cybertron_ml.evaluate`.\n"
    )
    a("## Headline (held-out test set)\n")
    a("| Metric | Value |\n|---|---|")
    a(f"| Tier 2 macro-F1 (7 families, argmax) | {_f(te['macro_f1'])} |")
    a(f"| Tier 2 weighted-F1 | {_f(te['weighted_f1'])} |")
    b = te["binary_attack_vs_benign"]
    a(
        f"| Tier 2 attack-vs-benign P / R / F1 | {_f(b['precision'])} / {_f(b['recall'])} / "
        f"{_f(b['f1'])} |"
    )
    a(f"| Tier 2 benign false-positive rate (argmax) | {_pct(te['benign_fpr'])} |")
    a(f"| **Cascade** attack recall (malicious+suspicious) | {_pct(ca['attack_recall'])} |")
    a(f"| **Cascade** benign false-positive rate | {_pct(ca['benign_fpr'])} |")
    a(f"| Cascade benign FPR at `malicious` only | {_pct(ca['benign_fpr_malicious_only'])} |")
    a(
        f"| Novel attacks flagged by cascade (n={nv.get('n', 0)}) | "
        f"{_pct(nv.get('cascade_flagged'))} |"
    )
    a(
        f"| Inference throughput (batch 500, console path) | "
        f"{lat['throughput_flows_per_s']:,} flows/s |"
    )
    a(
        f"| Single-flow latency p50 / p95 | {lat['single_flow_ms_p50']} ms / "
        f"{lat['single_flow_ms_p95']} ms |\n"
    )

    # dataset
    a("## 1. Dataset and cleaning\n")
    a(
        "Source: CIC-IDS2017 `TrafficLabelling` CSVs (8 files, 85 columns). Only the 36 CIC "
        "columns mapped to the canonical feature space are read; the 6 derived features are "
        "recomputed with the same formulas as the live path (`features.from_cic_frame`). "
        "IP / port / timestamp columns are loaded for analysis but are never features.\n"
    )
    a("| File | Raw rows | Empty rows dropped |\n|---|---:|---:|")
    for f in ds.get("files", []):
        a(f"| {f['file']} | {f['rows_raw']:,} | {f['rows_empty_dropped']:,} |")
    a(f"\nRows after dropping empty rows: **{ds['rows_loaded']:,}**.")
    if ds.get("sample_frac"):
        a(
            f"\n**Sampled run:** stratified sample_frac={ds['sample_frac']} → "
            f"{ds['rows_after_sampling']:,} rows."
        )
    a(
        f"\nNovel labels held out entirely (never trained on): {ds.get('novel_label_counts')} "
        f"→ {ds.get('novel_rows')} flows ({ds.get('novel_unique_rows')} unique feature vectors).\n"
    )
    a("**Deduplication** (on the 42 canonical features + family label):\n")
    a(f"- rows in: {dd.get('rows_in', 0):,}")
    a(f"- exact duplicates dropped: {dd.get('exact_duplicates_dropped', 0):,}")
    a(
        f"- rows dropped because the same feature vector carries conflicting labels: "
        f"{dd.get('conflicting_label_rows_dropped', 0):,} "
        f"({dd.get('conflicting_feature_vectors', 0):,} distinct vectors)"
    )
    a(f"- rows out: **{dd.get('rows_out', 0):,}**\n")
    before = ds.get("family_counts_before_dedup", {})
    after = ds.get("family_counts_after_dedup", {})
    a("| Family | Before dedup | After dedup | Train | Val | Test |")
    a("|---|---:|---:|---:|---:|---:|")
    sfc = ds.get("split_family_counts", {})
    for fam in sorted(before):
        a(
            f"| {fam} | {before[fam]:,} | {after.get(fam, 0):,} | "
            f"{sfc.get('train', {}).get(fam, 0):,} | {sfc.get('val', {}).get(fam, 0):,} | "
            f"{sfc.get('test', {}).get(fam, 0):,} |"
        )
    ss = ds.get("split_sizes", {})
    a(
        f"\nStratified split 70/15/15 (seeded): train {ss.get('train', 0):,} · "
        f"val {ss.get('val', 0):,} · test {ss.get('test', 0):,}."
    )
    if tr.get("benign_train_subsample"):
        a(
            f"\n**BENIGN subsampled in the training split only** to "
            f"{tr['benign_train_subsample']:,} rows (val/test untouched)."
        )
    a("")

    # comparison
    a("## 2. Model selection (validation set)\n")
    comp = m.get("model_comparison_val") or {}
    if comp:
        a("| Model | Val macro-F1 | Val weighted-F1 | Val accuracy | Train time | Size |")
        a("|---|---:|---:|---:|---:|---:|")
        for name, r in comp.items():
            a(
                f"| {name} | {_f(r.get('macro_f1'))} | {_f(r.get('weighted_f1'))} | "
                f"{_f(r.get('accuracy'))} | {r.get('train_seconds', 0):.0f} s | "
                f"{r.get('size_mb', 0):.1f} MB |"
            )
        a(f"\nSelected by validation macro-F1: **{m['classifier']}**.")
        if tr.get("params"):
            a(f"\nHyper-parameters: `{json.dumps(tr['params'])}`")
    else:
        a("(not available — run `cybertron_ml.train` to produce the comparison)")
    a("")

    a("## 3. Thresholds\n")
    a(
        f"`malicious` = **{th['malicious']}**, `suspicious` = **{th['suspicious']}**, "
        f"`anomaly_score` = **{th['anomaly_score']:.4f}**.\n"
    )
    cal = m.get("threshold_calibration") or {}
    if cal:
        a(
            "Tier 2 thresholds: smallest probability (on a 0.01 grid, with conservative floors "
            f"malicious ≥ {cal.get('floor_malicious')}, suspicious ≥ "
            f"{cal.get('floor_suspicious')}) at which, among validation flows whose top class "
            "is an attack, the fraction that really are attacks is ≥ 0.99 (malicious) / ≥ 0.90 "
            f"(suspicious). Degenerate → fallback 0.9/0.6. Fallback used: "
            f"**{cal.get('fallback_used')}**. Validation precision at `malicious`: "
            f"{_f(cal.get('precision_at_malicious'))} "
            f"(coverage {_pct(cal.get('coverage_at_malicious'))} of attack-predicted flows); "
            f"at `suspicious`: {_f(cal.get('precision_at_suspicious'))} "
            f"(coverage {_pct(cal.get('coverage_at_suspicious'))}).\n"
        )
        a(
            "Tier 3 threshold: 1st percentile of the IsolationForest `score_samples` on BENIGN "
            "validation flows (target 1% FPR; measured val FPR "
            f"{_pct(cal.get('anomaly_val_fpr'))}).\n"
        )

    a("## 4. Tier 2 classifier — test set\n")
    a("| Family | Precision | Recall | F1 | Support |\n|---|---:|---:|---:|---:|")
    for c, r in te["per_class"].items():
        a(
            f"| {c} | {_f(r['precision'])} | {_f(r['recall'])} | {_f(r['f1-score'])} | "
            f"{int(r['support']):,} |"
        )
    a(
        f"\nMacro-F1 **{_f(te['macro_f1'])}** · weighted-F1 {_f(te['weighted_f1'])} · "
        f"accuracy {_f(te['accuracy'])}.\n"
    )
    a(
        f"Binary attack-vs-benign (argmax ≠ BENIGN): precision {_f(b['precision'])}, recall "
        f"{_f(b['recall'])}, F1 {_f(b['f1'])}; benign false-positive rate "
        f"**{_pct(b['fpr'])}** ({b['fp']:,} of {b['fp'] + b['tn']:,} benign flows).\n"
    )
    a("Confusion matrix (rows = true, columns = predicted):\n")
    labs = te["confusion_matrix"]["labels"]
    a("| true \\ pred | " + " | ".join(labs) + " |")
    a("|---|" + "---:|" * len(labs))
    for lab, row in zip(labs, te["confusion_matrix"]["counts"], strict=True):
        a(f"| **{lab}** | " + " | ".join(f"{v:,}" for v in row) + " |")
    a("\n![normalised confusion matrix](confusion_matrix.png)")
    a("![confusion matrix counts](confusion_matrix_counts.png)")
    a("![precision-recall curves](pr_curves.png)\n")

    a("## 5. Full cascade (Tier 2 thresholds → Tier 3 anomaly) — test set\n")
    a(
        "Per flow: top class ≠ BENIGN and p ≥ malicious → malicious; p ≥ suspicious → "
        "suspicious; otherwise anomaly score < threshold → suspicious (tier anomaly); "
        "otherwise benign. Tier 1 rules are not included (they depend on user rules / live "
        "scan state).\n"
    )
    a("| Verdict | All flows | Benign flows | Attack flows |\n|---|---:|---:|---:|")
    for v in ("malicious", "suspicious", "benign"):
        a(
            f"| {v} | {ca['counts'][v]:,} | {ca['benign_flows'][v]:,} | "
            f"{ca['attack_flows'][v]:,} |"
        )
    a(
        f"\nSuspicious by tier: ml {ca['suspicious_by_tier']['ml']:,}, anomaly "
        f"{ca['suspicious_by_tier']['anomaly']:,}.\n"
    )
    a(
        f"- Attack recall (malicious or suspicious): **{_pct(ca['attack_recall'])}**"
        f"\n- Alert precision: {_pct(ca['alert_precision'])}"
        f"\n- Benign false-positive rate: **{_pct(ca['benign_fpr'])}** "
        f"(of which `malicious`: {_pct(ca['benign_fpr_malicious_only'])}; the rest are "
        "`suspicious`, mostly from the 1%-FPR anomaly tier)"
        f"\n- Tier 3 catches {_pct(ca.get('anomaly_recall_on_attacks_missed_by_tier2'))} of the "
        "attack flows that Tier 2 let through.\n"
    )
    a("| Family | Test flows | Flagged (mal+sus) | Malicious |\n|---|---:|---:|---:|")
    for fam, r in ca["per_family"].items():
        a(f"| {fam} | {r['n']:,} | {_pct(r['flagged'])} | {_pct(r['malicious'])} |")
    at = m["anomaly_test"]
    a(
        f"\nTier 3 alone on test: benign FPR {_pct(at['benign_fpr'])}, attack recall "
        f"{_pct(at['attack_recall_standalone'])}.\n"
    )

    a("## 6. Novel-attack test (labels never seen in training)\n")
    if nv.get("n"):
        a(
            "| Label | Flows | Tier 2 top class = attack | Tier 2 at thresholds | "
            "Tier 3 anomaly | Cascade flagged | Tier 2 predicted |"
        )
        a("|---|---:|---:|---:|---:|---:|---|")
        for lab, r in nv["per_label"].items():
            a(
                f"| {lab} | {r['n']} | {_pct(r['tier2_top_class_attack'])} | "
                f"{_pct(r['tier2_at_thresholds'])} | {_pct(r['tier3_anomaly'])} | "
                f"{_pct(r['cascade_flagged'])} | {r['tier2_predicted_classes']} |"
            )
        a(
            f"| **all** | {nv['n']} | {_pct(nv['tier2_top_class_attack'])} | "
            f"{_pct(nv['tier2_at_thresholds'])} | {_pct(nv['tier3_anomaly'])} | "
            f"**{_pct(nv['cascade_flagged'])}** | |\n"
        )
    else:
        a("No novel rows in this run.\n")

    a("## 7. Inference latency (console path)\n")
    a(f"{lat['note']}\n")
    a("| Measure | Value |\n|---|---:|")
    a(f"| Single flow p50 | {lat['single_flow_ms_p50']} ms |")
    a(f"| Single flow p95 | {lat['single_flow_ms_p95']} ms |")
    a(f"| Batch of {lat['batch_size']} p50 | {lat['batch_ms_p50']} ms |")
    a(f"| Batch of {lat['batch_size']} p95 | {lat['batch_ms_p95']} ms |")
    bd = lat["batch_breakdown_ms_p50"]
    a(
        f"| Batch breakdown p50 (features / classifier / anomaly) | {bd['features']} / "
        f"{bd['classifier']} / {bd['anomaly']} ms |"
    )
    a(f"| Throughput | **{lat['throughput_flows_per_s']:,} flows/s** |\n")

    a("## 8. Artifacts\n")
    a("| File | Size |\n|---|---:|")
    for k, v in m["artifact_sizes_mb"].items():
        a(f"| `{k}` | {v:.2f} MB |")
    a(
        "\n`classifier.joblib` exposes `predict_proba(ndarray[n,42])`; **probability column i "
        "corresponds to `model_card.json` `classes[i]`** (the model was trained on integer "
        "labels 0..k-1 in exactly that order). `anomaly.joblib` is an sklearn Pipeline "
        "(`arcsinh` → IsolationForest) exposing `score_samples(ndarray[n,42])`, higher = more "
        "normal.\n"
    )
    if m.get("feature_importances_top15"):
        a(f"## 9. Top-15 feature importances ({m.get('feature_importance_type')})\n")
        a("| # | Feature | Importance |\n|---:|---|---:|")
        for i, (f, v) in enumerate(m["feature_importances_top15"], 1):
            a(f"| {i} | `{f}` | {v:.4f} |")
        a("")
    if tr:
        a("## 10. Training run\n")
        a(
            f"seed {tr.get('seed')} · total wall time {tr.get('total_seconds', 0):.0f} s · "
            f"trained_at {tr.get('trained_at')} · platform {tr.get('platform')}\n"
        )

    a("## Limitations (read before quoting these numbers)\n")
    a(
        "- **Label quality.** CIC-IDS2017 has documented labelling and flow-construction "
        "errors (Engelen, Rimmer & Joosen, *Troubleshooting an Intrusion Detection Dataset: "
        "the CICIDS2017 Case Study*, IEEE SPW 2021): mislabelled attack flows (e.g. "
        "failed/aborted attack attempts labelled as attacks), TCP-teardown artefacts split "
        "into extra flows, and timeouts. We use the original labels; the relabelled "
        "corrected version would give different (generally more honest) numbers."
    )
    a(
        f"- **Duplicates.** {dd.get('exact_duplicates_dropped', 0):,} exact duplicates and "
        f"{dd.get('conflicting_label_rows_dropped', 0):,} label-conflicting rows were removed "
        "before splitting. Without this, identical flows would sit in both train and test and "
        "inflate every metric."
    )
    a(
        "- **Random split optimism.** The split is random per flow, not per time window or per "
        "attack session. Many flows of one attack run are near-duplicates (same tool, same "
        "target), so test flows have close neighbours in train. Expect noticeably lower "
        "numbers on a temporal split (e.g. train Mon–Wed, test Thu–Fri) and much lower on "
        "real home traffic."
    )
    a(
        "- **Domain gap to the live agent.** The model is trained on CICFlowMeter features but "
        "scores nfstream features. nfstream timestamps have millisecond resolution versus "
        "CICFlowMeter's microseconds (IAT/duration features of short flows are quantised to "
        "0 or 1000 µs live), flow-termination/timeout logic and TCP-flag counting are "
        "implemented differently, and CICFlowMeter has known bugs in some counters. The "
        "thresholds above were calibrated on CIC data only; live false-positive rates must "
        "be measured with the semi-real benchmark (agent on genuine home traffic)."
    )
    a(
        "- **Destination port excluded on purpose.** On CIC-IDS2017 the port is a shortcut "
        "(attacks target 21/22/80/8080) that would boost these numbers without generalising; "
        "ports are handled by the Tier 1 rules."
    )
    a(
        f"- **Novel set is tiny.** Only {nv.get('n', 0)} held-out flows (11 Heartbleed + 36 "
        "Infiltration); the novel-detection rate has a very wide confidence interval and "
        "Infiltration flows largely look like ordinary benign traffic at the flow level."
    )
    a(
        "- **Benign base rate.** A 1% anomaly FPR is small in a table but large in practice: "
        "a home network producing 10k flows/day would raise ~100 suspicious flows/day from "
        "Tier 3 alone before alert de-duplication; the console's alert aggregation and the "
        "allow-rule feedback loop are meant to absorb this."
    )
    a(
        "- **Lab traffic.** The benign traffic is synthetic office traffic from 2017 (B-Profile "
        "agents), not modern home/IoT traffic."
    )
    return "\n".join(L) + "\n"


# --- CLI ---------------------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Evaluate CyberTron model artifacts on CIC-IDS2017")
    ap.add_argument("--artifacts", default="ml/artifacts")
    ap.add_argument("--data", default="ml/data")
    ap.add_argument("--reports", default="ml/reports")
    ap.add_argument("--seed", type=int, default=None, help="default: from train_meta.json, else 42")
    ap.add_argument("--sample-frac", type=float, default=None)
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    from cybertron_ml.data import prepare

    meta_path = Path(args.artifacts) / "train_meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    tr = meta.get("training") or {}
    seed = args.seed if args.seed is not None else tr.get("seed", 42)
    frac = args.sample_frac if args.sample_frac is not None else tr.get("sample_frac")
    prep = prepare(args.data, seed=seed, sample_frac=frac, cache=not args.no_cache)
    m = evaluate(prep, args.artifacts, args.reports, train_meta=meta)
    print(json.dumps(_round(m["headline"]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
