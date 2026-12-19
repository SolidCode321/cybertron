"""Train the host (process) classifier on BETH + lab recordings.

    python -m cybertron_ml.train_host --beth DIR [--lab FILE.jsonl ...] --out DIR \
        [--reports ml/reports] [--seed 42]

Writes <out>/host_classifier.joblib (predict_proba(X[n,len(HOST_FEATURES)])[:,1] = P(malicious)),
<out>/host_card.json and <reports>/HOST_REPORT.md. BETH's evil events live only in its test
split, so all BETH processes and lab events are pooled and split by host (GroupShuffleSplit):
no host appears in both train and validation/test.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from cybertron_ml.host_features import HOST_FEATURE_VERSION, HOST_FEATURES, host_vector

TARGET_FPR = 0.01


def pick_threshold(y: np.ndarray, p: np.ndarray, target_fpr: float = TARGET_FPR) -> float:
    """Lowest threshold whose validation FPR <= target (so recall is maximised)."""
    neg = np.sort(p[y == 0])
    if len(neg) == 0:
        return 0.5
    k = int(np.floor(len(neg) * (1 - target_fpr)))
    t = neg[min(k, len(neg) - 1)]
    return float(min(max(np.nextafter(t, 1.0), 0.01), 1.0))


def metrics(y: np.ndarray, p: np.ndarray, t: float) -> dict:
    pred = p >= t
    tp = int((pred & (y == 1)).sum())
    fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum())
    tn = int((~pred & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {
        "precision": prec, "recall": rec,
        "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }  # fmt: skip


def train(
    events: list[dict],
    out: Path,
    reports: Path | None,
    seed: int = 42,
    sources=None,
    holdout: list[dict] | None = None,
) -> dict:
    """Lab events (host "lab:*") always go to training: there is one lab device, so a host split
    could leave it out entirely. ``holdout`` = a later lab run, scored only, never trained on."""
    import joblib
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GroupShuffleSplit

    X = np.array([host_vector(e) for e in events])
    y = np.array([int(e["label"]) for e in events])
    groups = np.array([str(e.get("host", "?")) for e in events])
    if len(set(groups)) < 3 or y.sum() < 2:
        raise SystemExit("need >=3 hosts and >=2 malicious processes to split and train")

    def split(idx, frac, s):
        # retry seeds until both halves contain both classes
        for k in range(50):
            a, b = next(
                GroupShuffleSplit(1, test_size=frac, random_state=s + k).split(
                    idx, groups=groups[idx]
                )
            )
            if y[idx[b]].any() and (y[idx[b]] == 0).any() and y[idx[a]].any():
                return idx[a], idx[b]
        raise SystemExit("could not host-split with both classes on each side")

    is_lab = np.array([g.startswith("lab:") for g in groups])
    tr_val, te = split(np.flatnonzero(~is_lab), 0.2, seed)
    tr, va = split(tr_val, 0.25, seed)
    tr = np.concatenate([tr, np.flatnonzero(is_lab)])
    clf = RandomForestClassifier(
        n_estimators=200, max_depth=20, min_samples_leaf=2, class_weight="balanced",
        n_jobs=-1, random_state=seed,
    )  # fmt: skip
    clf.fit(X[tr], y[tr])
    thr = pick_threshold(y[va], clf.predict_proba(X[va])[:, 1])
    m_val = metrics(y[va], clf.predict_proba(X[va])[:, 1], thr)
    m_test = metrics(y[te], clf.predict_proba(X[te])[:, 1], thr)
    m_hold = None
    if holdout:
        Xh = np.array([host_vector(e) for e in holdout])
        yh = np.array([int(e["label"]) for e in holdout])
        m_hold = metrics(yh, clf.predict_proba(Xh)[:, 1], thr)
    imp = sorted(
        zip(HOST_FEATURES, clf.feature_importances_.tolist(), strict=True), key=lambda t: -t[1]
    )

    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, out / "host_classifier.joblib", compress=3)
    card = {
        "feature_version": HOST_FEATURE_VERSION,
        "features": HOST_FEATURES,
        "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "model": "RandomForestClassifier(class_weight=balanced)",
        "threshold": thr,
        "target_fpr": TARGET_FPR,
        "metrics": {"validation": m_val, "test": m_test, "lab_holdout": m_hold},
        "data": {
            "processes": len(y), "malicious": int(y.sum()), "hosts": len(set(groups)),
            "train": len(tr), "validation": len(va), "test": len(te),
            "test_malicious": int(y[te].sum()),
        },
        "sources": sources or [],
        "seed": seed,
    }  # fmt: skip
    (out / "host_card.json").write_text(json.dumps(card, indent=2) + "\n")
    if reports:
        reports.mkdir(parents=True, exist_ok=True)
        (reports / "HOST_REPORT.md").write_text(report(card, imp))
    return card


def _hold_row(m: dict | None) -> str:
    if not m:
        return ""
    return (
        f"| lab hold-out (AWS, unseen run) | {m['precision']:.3f} | {m['recall']:.3f} | "
        f"{m['f1']:.3f} | {m['fpr']:.4f} |"
    )


def report(card: dict, imp: list) -> str:
    d, mv, mt = card["data"], card["metrics"]["validation"], card["metrics"]["test"]
    c = mt["confusion"]
    rows = "\n".join(f"| {n} | {v:.3f} |" for n, v in imp)
    return f"""# Host (process) model report

Feature version {card["feature_version"]}, model {card["model"]}, trained {card["trained_at"]}.
Sources: {", ".join(card["sources"]) or "n/a"}.

Data: {d["processes"]} processes ({d["malicious"]} malicious) on {d["hosts"]} hosts;
host-grouped split train/val/test = {d["train"]}/{d["validation"]}/{d["test"]}
({d["test_malicious"]} malicious in test). Threshold {card["threshold"]:.3f}, chosen on validation
for FPR <= {card["target_fpr"]:.0%}.

| split | precision | recall | F1 | FPR |
|---|---|---|---|---|
| validation | {mv["precision"]:.3f} | {mv["recall"]:.3f} | {mv["f1"]:.3f} | {mv["fpr"]:.4f} |
| test | {mt["precision"]:.3f} | {mt["recall"]:.3f} | {mt["f1"]:.3f} | {mt["fpr"]:.4f} |
{_hold_row(card["metrics"].get("lab_holdout"))}
Test confusion matrix: TN {c["tn"]}, FP {c["fp"]}, FN {c["fn"]}, TP {c["tp"]}.

## Feature importances
| feature | importance |
|---|---|
{rows}

## Caveats
- BETH is one honeypot campaign (a single attack family) on a small host set; high scores
  mostly show that this attack is separable, not that unseen attacks are caught.
- BETH records kernel syscalls; our agent polls psutil/proc events, so connection, open-file
  and thread counts differ in distribution (domain shift). Lab data is small.
- Host-grouped split prevents leakage across hosts but the test set is still few hosts.
- BETH per-host 2021may files lack threadId/mountNamespace (neutral defaults used), and only
  2 of its 6 hosts carry evil labels; validation holds very few malicious processes, so the
  threshold and validation numbers are noisy.
- Rules tier (`host_rules`) remains the primary defence for known-bad patterns.
"""


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--beth", type=Path)
    ap.add_argument("--lab", type=Path, nargs="*", default=[])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--reports", type=Path, default=Path("ml/reports"))
    ap.add_argument("--holdout", type=Path, nargs="*", default=[], help="lab JSONL, scored only")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(argv)
    from cybertron_ml.beth import load_beth_dir
    from cybertron_ml.lab import load_lab

    events, sources = [], []
    if a.beth:
        events += load_beth_dir(a.beth)
        sources.append(f"BETH:{a.beth.name}")
    for f in a.lab:
        events += load_lab(f)
        sources.append(f"lab:{f.name}")
    holdout = [e for f in a.holdout for e in load_lab(f)]
    card = train(events, a.out, a.reports, a.seed, sources, holdout)
    print(json.dumps({k: card[k] for k in ("threshold", "metrics", "data")}, indent=2))


if __name__ == "__main__":
    main()
