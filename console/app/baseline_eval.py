"""Evaluate a per-device baseline against the global anomaly model on one agent's traffic.

    python -m app.baseline_eval --agent <agent-id> [--first H --step H] [--split 0.7] [--days 7]

The agent's eligible flows (docs/CONTRACT.md, Phase 1c-c) are, by construction, the device's
normal traffic, so a held-out flag rate is a false-alarm rate. Default protocol: **rolling-origin
folds** (as in ``cybertron_ml.baseline_research``): fold ``i`` trains a baseline exactly like the
worker (method M2, validation-calibrated threshold, seen services) on every flow before
``first + i*step`` hours and tests on the next ``step`` hours. ``--split F`` keeps the old single
time-ordered split (train on the first ``F``, test on the rest).

Reported per fold and pooled: the device baseline's flag rate (target ``BASELINE_FPR``), split
into the shape part (``score < threshold``) and the **new-service rate** (flows of a service
never seen in training), the calibrated threshold, the anomaly alerts per day the console would
raise (with the ``ANOMALY_ALERT_*`` gate), and the global model's flag rate for comparison.
Prints a JSON document followed by a short text summary.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.baseline import (
    RECORD_COLUMNS,
    eligible_condition,
    features_of,
    fit_baseline,
    flow_row_to_record,
    service_of,
)
from app.core.config import get_settings
from app.detection.models import ModelBundle, get_model_bundle
from app.models import Flow


def load_records(session: Session, agent_id: uuid.UUID, days: float) -> list[dict[str, Any]]:
    since = datetime.now(UTC) - timedelta(days=days)
    rows = session.execute(
        select(*RECORD_COLUMNS)
        .where(Flow.agent_id == agent_id, eligible_condition(since))
        .order_by(Flow.flow_start, Flow.id)
    ).all()
    return [flow_row_to_record(r) for r in rows]


def _rate(flags) -> float:
    return round(float(flags.mean()), 4) if len(flags) else 0.0


# ------------------------------------------------------------------ folds
@dataclass(frozen=True)
class Fold:
    index: int
    t0: float  # hours since the first flow: train on [0, t0), test on [t0, t1)
    t1: float


def make_folds(hours_max: float, first: float, step: float) -> list[Fold]:
    """Rolling-origin folds: origins ``first, first+step, ...`` while ``< hours_max``."""
    if first <= 0 or step <= 0:
        raise ValueError("first and step must be positive")
    folds, t = [], first
    while t < hours_max:
        folds.append(Fold(len(folds), t, t + step))
        t += step
    return folds


def default_folds(hours_max: float, n: int = 3) -> list[Fold]:
    """``n`` folds over the second half of the time span (train on at least the first half)."""
    if hours_max <= 0:
        raise ValueError("all flows have the same timestamp: cannot build time folds")
    step = hours_max / (2 * n)
    first = hours_max / 2
    return [Fold(i, first + i * step, first + (i + 1) * step) for i in range(n)]


def count_alerts(
    times_s: Sequence[float],
    keys: Sequence[Any],
    flags: Sequence[bool],
    gate_flows: int = 2,
    gate_s: float = 300.0,
    window_s: float = 900.0,
) -> int:
    """Anomaly alerts the console would open (``AlertAggregator`` with its alert gate)."""
    recent: dict[Any, deque] = {}
    last: dict[Any, float] = {}
    alerts = 0
    for t, k, f in sorted(zip(times_s, keys, flags, strict=True), key=lambda x: x[0]):
        if not f:
            continue
        if k in last and t - last[k] < window_s:
            last[k] = t
            continue
        q = recent.setdefault(k, deque())
        q.append(t)
        while q and t - q[0] >= gate_s:
            q.popleft()
        if len(q) >= max(1, gate_flows):
            alerts += 1
            last[k] = t
            q.clear()
    return alerts


# ------------------------------------------------------------------ evaluation
def _score_window(
    train: Sequence[Mapping[str, Any]],
    test: Sequence[Mapping[str, Any]],
    fpr: float,
    val_fraction: float,
    gate: tuple[int, float],
) -> dict[str, Any]:
    import numpy as np  # noqa: PLC0415

    started = time.monotonic()
    fitted = fit_baseline(train, fpr, val_fraction)
    train_s = time.monotonic() - started
    X_test = features_of(test)  # noqa: N806 - ML convention
    shape = fitted.model.score_samples(X_test) < fitted.threshold
    seen = {tuple(s) for s in fitted.services}
    keys = [service_of(r) for r in test]
    novel = np.array([k is not None and k not in seen for k in keys], dtype=bool)
    flags = shape | novel
    span_h = (test[-1]["flow_start_ms"] - test[0]["flow_start_ms"]) / 3.6e6 if test else 0.0
    alerts = count_alerts(
        [r["flow_start_ms"] / 1000.0 for r in test],
        [r.get("src_ip") for r in test],
        flags.tolist(),
        *gate,
    )
    return {
        "threshold": round(fitted.threshold, 4),
        "q_eff": round(fitted.q_eff, 6),
        "n_fit": fitted.n_fit,
        "n_val": fitted.n_val,
        "n_services": len(fitted.services),
        "test_flag_rate": _rate(flags),
        "test_flagged": int(flags.sum()),
        "shape_flag_rate": _rate(shape),
        "new_service_rate": _rate(novel),
        "new_service_flagged": int(novel.sum()),
        "alerts": alerts,
        "alerts_per_day": round(alerts * 24.0 / span_h, 2) if span_h > 0 else None,
        "train_seconds": round(train_s, 2),
        "_flags": flags,
    }


def _global(bundle: ModelBundle | None, test: Sequence[Mapping[str, Any]]):
    t_global = bundle.thresholds.get("anomaly_score") if bundle is not None else None
    if bundle is None or bundle.anomaly is None or t_global is None or not test:
        return None
    flags = bundle.anomaly.score_samples(features_of(test)) < t_global
    return {
        "threshold": round(float(t_global), 4),
        "model_version": (bundle.card or {}).get("model_version"),
        "test_flag_rate": _rate(flags),
        "test_flagged": int(flags.sum()),
    }


def evaluate(
    records: Sequence[Mapping[str, Any]],
    split: float | None = None,
    bundle: ModelBundle | None = None,
    fpr: float = 0.0025,
    val_fraction: float = 0.2,
    folds: Sequence[Fold] | None = None,
    min_train: int = 50,
    gate: tuple[int, float] = (2, 300.0),
) -> dict[str, Any]:
    """Evaluate on time-ordered ``records``: rolling folds (default) or one ``split``."""
    n = len(records)
    out: dict[str, Any] = {
        "n_flows": n,
        "target_fpr": fpr,
        "val_fraction": val_fraction,
        "alert_gate": {"min_flows": gate[0], "within_s": gate[1]},
    }
    if split is not None:
        if not 0.0 < split < 1.0:
            raise ValueError("split must be between 0 and 1")
        k = int(n * split)
        if k < 10 or n - k < 1:
            raise ValueError(f"not enough eligible flows to evaluate ({n})")
        train, test = list(records[:k]), list(records[k:])
        device = _score_window(train, test, fpr, val_fraction, gate)
        device.pop("_flags")
        out.update(
            mode="split",
            split=split,
            n_train=len(train),
            n_test=len(test),
            device_baseline=device,
            global_model=_global(bundle, test),
        )
        return out

    if n < 10:
        raise ValueError(f"not enough eligible flows to evaluate ({n})")
    t_first = records[0]["flow_start_ms"]
    hours = [(r["flow_start_ms"] - t_first) / 3.6e6 for r in records]
    if folds is None:
        folds = default_folds(hours[-1])
    rows: list[dict[str, Any]] = []
    pooled_flags, pooled_test = [], []
    for f in folds:
        train = [r for r, h in zip(records, hours, strict=True) if h < f.t0]
        test = [r for r, h in zip(records, hours, strict=True) if f.t0 <= h < f.t1]
        if len(train) < min_train or not test:
            continue
        device = _score_window(train, test, fpr, val_fraction, gate)
        pooled_flags.extend(device.pop("_flags").tolist())
        pooled_test.extend(test)
        rows.append(
            {
                "fold": f.index,
                "train_h": [0.0, round(f.t0, 3)],
                "test_h": [round(f.t0, 3), round(f.t1, 3)],
                "n_train": len(train),
                "n_test": len(test),
                "device_baseline": device,
                "global_model": _global(bundle, test),
            }
        )
    if not rows:
        raise ValueError(f"not enough eligible flows to evaluate ({n}): no usable fold")
    n_test = sum(r["n_test"] for r in rows)
    flagged = sum(pooled_flags)
    novel = sum(r["device_baseline"]["new_service_flagged"] for r in rows)
    pooled: dict[str, Any] = {
        "n_test": n_test,
        "test_flagged": flagged,
        "test_flag_rate": round(flagged / n_test, 4),
        "new_service_flagged": novel,
        "new_service_rate": round(novel / n_test, 4),
        "alerts": sum(r["device_baseline"]["alerts"] for r in rows),
    }
    globs = [r["global_model"] for r in rows if r["global_model"]]
    if globs:
        g = sum(x["test_flagged"] for x in globs)
        pooled["global_test_flagged"] = g
        pooled["global_test_flag_rate"] = round(g / n_test, 4)
    out.update(mode="folds", hours=round(hours[-1], 3), folds=rows, pooled=pooled)
    return out


def summary(result: Mapping[str, Any]) -> str:
    target = result["target_fpr"]
    if result.get("mode") == "split":
        d = result["device_baseline"]
        lines = [
            f"{result['n_flows']} eligible flows: trained on the first {result['n_train']}, "
            f"held out the last {result['n_test']}.",
            f"Device baseline: flags {d['test_flag_rate']:.2%} of held-out flows "
            f"({d['test_flagged']}), target {target:.2%}; new services {d['new_service_rate']:.2%}"
            f"; threshold {d['threshold']} (q={d['q_eff']:.4f}).",
        ]
        g = result.get("global_model")
        if g:
            lines.append(
                f"Global model:    flags {g['test_flag_rate']:.2%} of held-out flows "
                f"({g['test_flagged']})."
            )
        else:
            lines.append("Global model:    not loaded (no anomaly.joblib in MODEL_DIR).")
        return "\n".join(lines)

    p = result["pooled"]
    lines = [
        f"{result['n_flows']} eligible flows over {result['hours']:.1f} h, "
        f"{len(result['folds'])} rolling folds, {p['n_test']} held-out flows.",
    ]
    for r in result["folds"]:
        d = r["device_baseline"]
        lines.append(
            f"  fold {r['fold']}: train {r['n_train']:>6} test {r['n_test']:>5}  "
            f"flags {d['test_flag_rate']:.2%} (new services {d['new_service_rate']:.2%})  "
            f"threshold {d['threshold']}  alerts {d['alerts']}"
        )
    lines.append(
        f"Device baseline: flags {p['test_flag_rate']:.2%} of held-out flows "
        f"({p['test_flagged']}), target {target:.2%}; new-service rate {p['new_service_rate']:.2%}"
        f"; {p['alerts']} alert(s)."
    )
    if "global_test_flag_rate" in p:
        lines.append(
            f"Global model:    flags {p['global_test_flag_rate']:.2%} of held-out flows "
            f"({p['global_test_flagged']})."
        )
    else:
        lines.append("Global model:    not loaded (no anomaly.joblib in MODEL_DIR).")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    settings = get_settings()
    p = argparse.ArgumentParser(prog="python -m app.baseline_eval", description=__doc__)
    p.add_argument("--agent", required=True, type=uuid.UUID, help="agent id")
    p.add_argument(
        "--split", type=float, default=None, help="single split: train fraction (e.g. 0.7)"
    )
    p.add_argument("--first", type=float, default=None, help="first fold origin (hours)")
    p.add_argument("--step", type=float, default=None, help="test window per fold (hours)")
    p.add_argument(
        "--days",
        type=float,
        default=float(settings.baseline_window_days),
        help="look back this many days (default BASELINE_WINDOW_DAYS)",
    )
    args = p.parse_args(argv)

    from app.core.db import get_sessionmaker  # noqa: PLC0415

    with get_sessionmaker()() as session:
        records = load_records(session, args.agent, args.days)
    try:
        folds = None
        if args.split is None and (args.first is not None or args.step is not None):
            if not records:
                raise ValueError("not enough eligible flows to evaluate (0)")
            span = (records[-1]["flow_start_ms"] - records[0]["flow_start_ms"]) / 3.6e6
            step = args.step if args.step is not None else max(span / 6, 1e-6)
            first = args.first if args.first is not None else span / 2
            folds = make_folds(span, first, step)
        result = evaluate(
            records,
            args.split,
            get_model_bundle(),
            settings.baseline_fpr,
            settings.baseline_val_fraction,
            folds=folds,
            gate=(int(settings.anomaly_alert_min_flows), float(settings.anomaly_alert_gate_s)),
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result["agent_id"] = str(args.agent)
    print(json.dumps(result, indent=2))
    print()
    print(summary(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
