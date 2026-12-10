"""Device-baseline helper for adaptivity_demo.sh. Runs INSIDE the console worker container:

    docker compose -f deploy/docker-compose.yml exec -T worker \
        python - <agent_id> count|train [learn_start_iso] < benchmark/adaptivity_baseline.py

count  -> prints {"eligible": N, "min_flows": M} (same eligibility rule as app.baseline)
train  -> calls app.baseline.run_baseline_cycle(sessions, settings): exactly what the worker's
          own baseline thread does every BASELINE_INTERVAL_MIN (15 min); calling it now only
          shortens that wait. If the worker's periodic cycle had already trained this agent's
          baseline *before* learn_start (i.e. on phase-A traffic only), the 24 h retrain rule
          would skip it, so we then also call app.baseline.train_agent for that one agent to
          include the learning traffic. Prints a JSON report.
"""

import json
import sys
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from app.baseline import eligible_condition, run_baseline_cycle, train_agent
from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.models import DeviceBaseline, Flow
from app.models.base import as_utc

agent_id = uuid.UUID(sys.argv[1])
mode = sys.argv[2]
settings = get_settings()
sessions = get_sessionmaker()


def eligible() -> int:
    since = datetime.now(UTC) - timedelta(days=settings.baseline_window_days)
    with sessions() as s:
        return int(
            s.scalar(
                select(func.count()).where(Flow.agent_id == agent_id, eligible_condition(since))
            )
            or 0
        )


def row_view() -> dict:
    with sessions() as s:
        row = s.get(DeviceBaseline, agent_id)
        if row is None:
            return {"status": None}
        return {
            "status": row.status,
            "eligible_flows": row.eligible_flows,
            "n_train": row.n_train,
            "threshold": row.threshold,
            "version": row.version,
            "trained_at": as_utc(row.trained_at).isoformat() if row.trained_at else None,
            "model_bytes": len(row.model or b""),
        }


if mode == "count":
    print(json.dumps({"eligible": eligible(), "min_flows": settings.baseline_min_flows}))
elif mode == "train":
    learn_start = datetime.fromisoformat(sys.argv[3].replace("Z", "+00:00"))
    before = row_view()
    results = run_baseline_cycle(sessions, settings)
    mine = [r for r in results if r.agent_id == agent_id]
    forced = False
    after = row_view()
    trained_at = after.get("trained_at")
    if not mine and after.get("status") == "active" and trained_at and \
            datetime.fromisoformat(trained_at) < learn_start:
        # Trained earlier by the worker's periodic cycle on phase-A data only: retrain now.
        res = train_agent(sessions, agent_id, settings)
        forced = res is not None
        mine = [res] if res else []
        after = row_view()
    print(json.dumps({
        "called": "app.baseline.run_baseline_cycle(get_sessionmaker(), get_settings())",
        "forced_retrain_via_train_agent": forced,
        "eligible_flows_now": eligible(),
        "min_flows": settings.baseline_min_flows,
        "baseline_fpr": settings.baseline_fpr,
        "trained_this_call": [
            {"n_train": r.n_train, "threshold": round(r.threshold, 5), "version": r.version,
             "duration_s": round(r.duration_s, 2)}
            for r in mine
        ],
        "row_before": before,
        "row_after": after,
    }))
else:
    sys.exit(f"unknown mode {mode}")
