"""Evaluate a per-device baseline against the global anomaly model on one agent's traffic.

    python -m app.baseline_eval --agent <agent-id> [--split 0.7] [--days 7]

Time-ordered split of the agent's eligible flows (docs/CONTRACT.md, Phase 1c-c): a baseline
is trained on the first ``split`` part and both models score the held-out rest. Since the
eligible flows are (by construction) the device's normal traffic, the held-out flag rate is
a false-alarm rate: the device baseline should sit near ``BASELINE_FPR`` (1%), the global
model shows how much the public-dataset "normal" disagrees with this device.
Prints a JSON document followed by a short text summary.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from collections.abc import Mapping, Sequence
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


def evaluate(
    records: Sequence[Mapping[str, Any]],
    split: float = 0.7,
    bundle: ModelBundle | None = None,
    fpr: float = 0.01,
) -> dict[str, Any]:
    """Train on the first ``split`` of time-ordered ``records``; flag rates on the rest."""
    if not 0.0 < split < 1.0:
        raise ValueError("split must be between 0 and 1")
    n = len(records)
    k = int(n * split)
    if k < 10 or n - k < 1:
        raise ValueError(f"not enough eligible flows to evaluate ({n})")
    train, test = list(records[:k]), list(records[k:])

    started = time.monotonic()
    model, threshold = fit_baseline(train, fpr)
    train_s = time.monotonic() - started
    X_train, X_test = features_of(train), features_of(test)  # noqa: N806
    device_test = model.score_samples(X_test) < threshold
    out: dict[str, Any] = {
        "n_flows": n,
        "n_train": len(train),
        "n_test": len(test),
        "split": split,
        "target_fpr": fpr,
        "device_baseline": {
            "threshold": round(threshold, 4),
            "train_flag_rate": _rate(model.score_samples(X_train) < threshold),
            "test_flag_rate": _rate(device_test),
            "test_flagged": int(device_test.sum()),
            "train_seconds": round(train_s, 2),
        },
        "global_model": None,
    }
    t_global = bundle.thresholds.get("anomaly_score") if bundle is not None else None
    if bundle is not None and bundle.anomaly is not None and t_global is not None:
        global_test = bundle.anomaly.score_samples(X_test) < t_global
        out["global_model"] = {
            "threshold": round(float(t_global), 4),
            "model_version": (bundle.card or {}).get("model_version"),
            "test_flag_rate": _rate(global_test),
            "test_flagged": int(global_test.sum()),
        }
    return out


def summary(result: Mapping[str, Any]) -> str:
    d = result["device_baseline"]
    lines = [
        f"{result['n_flows']} eligible flows: trained on the first {result['n_train']}, "
        f"held out the last {result['n_test']}.",
        f"Device baseline: flags {d['test_flag_rate']:.1%} of held-out flows "
        f"({d['test_flagged']}), target {result['target_fpr']:.1%}.",
    ]
    g = result.get("global_model")
    if g:
        lines.append(
            f"Global model:    flags {g['test_flag_rate']:.1%} of held-out flows "
            f"({g['test_flagged']})."
        )
    else:
        lines.append("Global model:    not loaded (no anomaly.joblib in MODEL_DIR).")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    settings = get_settings()
    p = argparse.ArgumentParser(prog="python -m app.baseline_eval", description=__doc__)
    p.add_argument("--agent", required=True, type=uuid.UUID, help="agent id")
    p.add_argument("--split", type=float, default=0.7, help="train fraction (default 0.7)")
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
        result = evaluate(records, args.split, get_model_bundle(), settings.baseline_fpr)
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
