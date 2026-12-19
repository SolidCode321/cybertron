"""Train the L1 triage model from labelled benchmark incidents.

    python -m cybertron_ml.train_triage --run LOG ALERTS [--run ...] --out DIR [--seed 42]

LOG = host_attack_log.csv (scenario,label,expected,start_ms,end_ms,repeat), ALERTS = alerts.jsonl
(created_ms, kind, tier, severity) as in benchmark/score_host.py. All alerts inside one scenario
run's window [start-2 s, end+45 s] form one incident; label = the log's label. Runs with no alert
create no incident (nothing to triage) and are only counted. Network results.csv only carries
per-run kind/severity/tier counts without pairing or timestamps, so it is not used.

Validation = leave-one-scenario-out over the real incidents (no scenario in both train and
validation; all rounds of a scenario share a group). Training data is augmented (train side only):
random subsets of an attack incident's alerts that keep >=1 rules-tier alert (label kept), and
benign look-alikes = single host_ml/anomaly alerts from benign incidents. Writes
triage_model.joblib (predict_proba[:,1] = P(attack)) and triage_card.json.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from cybertron_ml.triage_features import (
    TRIAGE_FEATURE_VERSION,
    TRIAGE_FEATURES,
    triage_vector,
)

WINDOW_PRE_MS, WINDOW_POST_MS = 2000, 45000
# kind -> tactics (the console keeps its own table; keep consistent)
KIND_TACTICS: dict[str, list[str]] = {
    "host_reverse_shell": ["execution", "command_and_control"],
    "host_persistence": ["persistence"],
    "host_credentials": ["credential_access", "persistence"],
    "host_new_suid": ["privilege_escalation"],
    "host_tmp_exec": ["execution", "defense_evasion"],
    "host_tmp_exec_file": ["execution", "defense_evasion"],
    "host_exe_deleted": ["defense_evasion"],
    "host_miner": ["impact"],
    "host_scanner": ["discovery"],
    "host_download_exec": ["execution"],
    "host_service_shell": ["initial_access", "execution"],
    "host_shell_outbound": ["command_and_control"],
    "host_system_bin": ["defense_evasion"],
}


def make_incident(alerts: list[dict]) -> dict:
    al = sorted(alerts, key=lambda a: int(a["created_ms"]))
    tactics: list[str] = []
    for a in al:
        tactics += [t for t in KIND_TACTICS.get(a.get("kind", ""), []) if t not in tactics]
    ts = [int(a["created_ms"]) for a in al]
    return {
        "alerts": al, "attack": [], "tactics": tactics, "intel_hits": 0,
        "entities": {"ips": [], "domains": [], "processes": [], "files": []},
        "novel_entities": 0, "feedback_fp": 0, "agent_count": 1,
        "duration_s": (ts[-1] - ts[0]) / 1000 if ts else 0.0,
    }  # fmt: skip


def build_incidents(log: str, alerts_path: str, tag: str = "") -> tuple[list[dict], int]:
    """-> ([{incident, label, group, run}], runs_without_alerts)."""
    with open(log) as f:
        runs = list(csv.DictReader(f))
    alerts = [json.loads(x) for x in Path(alerts_path).read_text().splitlines() if x.strip()]
    alerts = [a for a in alerts if str(a.get("kind", "")).startswith("host_")]
    out, quiet = [], 0
    for r in runs:
        lo, hi = int(r["start_ms"]) - WINDOW_PRE_MS, int(r["end_ms"]) + WINDOW_POST_MS
        hit = [a for a in alerts if lo <= int(a["created_ms"]) <= hi]
        if not hit:
            quiet += 1
            continue
        out.append({
            "incident": make_incident(hit), "label": int(r["label"]), "group": r["scenario"],
            "run": f"{tag}{r['scenario']}#{r['repeat']}",
        })  # fmt: skip
    return out, quiet


def _rng(seed: int) -> random.Random:
    return random.Random(seed)  # noqa: S311 (reproducible augmentation, not crypto)


def augment(items: list[dict], rng: random.Random, n_per: int = 8) -> list[dict]:
    out = list(items)
    for it in items:
        al = it["incident"]["alerts"]
        for _ in range(n_per):
            if it["label"] == 1:
                k = rng.randint(1, len(al))
                sub = rng.sample(al, k)
                if not any(a.get("tier") in ("rules", "host_rules") for a in sub):
                    continue
                out.append({**it, "incident": make_incident(sub)})
            else:  # benign look-alike: one low-grade ml/anomaly alert
                weak = [a for a in al if a.get("tier") in ("host_ml", "anomaly", "ml")]
                if weak:
                    out.append({**it, "incident": make_incident([rng.choice(weak)])})
    return out


def _X(items: list[dict]) -> np.ndarray:
    return np.array([triage_vector(i["incident"]) for i in items], dtype=float)


def _model(kind: str, seed: int):
    from sklearn.ensemble import HistGradientBoostingClassifier  # noqa: PLC0415
    from sklearn.linear_model import LogisticRegression  # noqa: PLC0415
    from sklearn.pipeline import make_pipeline  # noqa: PLC0415
    from sklearn.preprocessing import StandardScaler  # noqa: PLC0415

    if kind == "logreg":
        return make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))
    return HistGradientBoostingClassifier(max_depth=3, max_iter=60, random_state=seed)


def fit(kind: str, items: list[dict], seed: int):
    """Fit + sigmoid-calibrate on augmented items; calibration folds are grouped by scenario."""
    from sklearn.calibration import CalibratedClassifierCV  # noqa: PLC0415
    from sklearn.model_selection import GroupKFold  # noqa: PLC0415

    X, y = _X(items), np.array([i["label"] for i in items])
    g = np.array([i["group"] for i in items])
    if len(set(g)) < 3 or len(set(y)) < 2:
        return _model(kind, seed).fit(X, y)
    cv = list(GroupKFold(n_splits=min(3, len(set(g)))).split(X, y, g))
    cv = [(a, b) for a, b in cv if len(set(y[a])) == 2]
    if not cv:
        return _model(kind, seed).fit(X, y)
    return CalibratedClassifierCV(_model(kind, seed), method="sigmoid", cv=cv).fit(X, y)


def oof(kind: str, real: list[dict], seed: int) -> np.ndarray:
    p = np.zeros(len(real))
    for grp in sorted({i["group"] for i in real}):
        tr = [i for i in real if i["group"] != grp]
        te = [k for k, i in enumerate(real) if i["group"] == grp]
        if len({i["label"] for i in tr}) < 2:
            p[te] = 0.5
            continue
        m = fit(kind, augment(tr, _rng(seed)), seed)
        p[te] = m.predict_proba(_X([real[k] for k in te]))[:, 1]
    return p


def thresholds(y: np.ndarray, p: np.ndarray) -> dict:
    """auto_close_benign: 0.9 x lowest validation attack score, capped at 0.3."""
    atk = p[y == 1]
    close = min(float(atk.min()) * 0.9, 0.3) if len(atk) else 0.0
    return {"auto_close_benign": close, "escalate": 0.5}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", nargs=2, action="append", metavar=("LOG", "ALERTS"), required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    real, quiet = [], 0
    for n, (log, al) in enumerate(a.run):
        its, q = build_incidents(log, al, f"r{n + 1}:")
        real, quiet = real + its, quiet + q
    y = np.array([i["label"] for i in real])
    scores = {}
    for kind in ("logreg", "hgb"):
        p = oof(kind, real, a.seed)
        eps = 1e-6
        scores[kind] = (float(-np.mean(y * np.log(p + eps) + (1 - y) * np.log(1 - p + eps))), p)
    best = min(scores, key=lambda k: scores[k][0])
    p = scores[best][1]
    th = thresholds(y, p)
    model = fit(best, augment(real, _rng(a.seed)), a.seed)
    closed, esc = p <= th["auto_close_benign"], p >= th["escalate"]
    card = {
        "feature_version": TRIAGE_FEATURE_VERSION, "features": TRIAGE_FEATURES, "model": best,
        "thresholds": th, "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "data": {"incidents": len(real), "attack": int(y.sum()), "benign": int((1 - y).sum()),
                 "runs_without_alerts": quiet, "scenarios": len({i["group"] for i in real})},
        "metrics": {
            "validation": "leave-one-scenario-out",
            "log_loss": {k: v[0] for k, v in scores.items()},
            "attacks_escalated": int((esc & (y == 1)).sum()),
            "attacks_auto_closed": int((closed & (y == 1)).sum()),
            "benign_auto_closed": int((closed & (y == 0)).sum()),
        },
    }  # fmt: skip
    import joblib  # noqa: PLC0415

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out / "triage_model.joblib", compress=3)
    (out / "triage_card.json").write_text(json.dumps(card, indent=2))
    print(json.dumps({k: card[k] for k in ("model", "thresholds", "data", "metrics")}, indent=2))


if __name__ == "__main__":
    main()
