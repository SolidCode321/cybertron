"""Per-device adaptive anomaly baseline (docs/CONTRACT.md, Phase 1c-c).

Tier 3 learns each device's *own* normal traffic instead of relying only on the global
IsolationForest trained on CIC-IDS2017. The worker calls :func:`run_baseline_cycle` every
``BASELINE_INTERVAL_MIN`` minutes:

* eligible flows of an agent = received in the last ``BASELINE_WINDOW_DAYS`` and not flagged
  by Tier 1 or Tier 2 (verdict benign/unknown, or tier ``anomaly``: anomaly-only flags are
  exactly what the baseline must learn to accept);
* once an agent has ``BASELINE_MIN_FLOWS`` eligible flows (and again every
  ``BASELINE_RETRAIN_HOURS``) a ``Pipeline(arcsinh, IsolationForest)`` is trained on the most
  recent ``BASELINE_MAX_FLOWS`` of them; ``threshold`` = the ``BASELINE_FPR`` quantile of the
  training scores.

Training happens outside any database transaction (read, close, fit, then write).
"""

from __future__ import annotations

import io
import logging
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.models import Agent, DeviceBaseline, Flow
from app.models.base import as_utc

log = logging.getLogger("cybertron.baseline")

# Flow columns needed to rebuild a FlowRecord (and therefore the feature vector).
RECORD_COLUMNS = (
    Flow.flow_start,
    Flow.flow_end,
    Flow.src_ip,
    Flow.src_port,
    Flow.dst_ip,
    Flow.dst_port,
    Flow.protocol,
    Flow.ip_version,
    Flow.src_mac,
    Flow.packets,
    Flow.bytes,
    Flow.src2dst_packets,
    Flow.src2dst_bytes,
    Flow.dst2src_packets,
    Flow.dst2src_bytes,
    Flow.duration_ms,
    Flow.application,
    Flow.server_name,
    Flow.features,
)


# ------------------------------------------------------------------ flow row -> FlowRecord
def _ms(dt: datetime) -> int:
    return round(as_utc(dt).timestamp() * 1000)  # type: ignore[union-attr]


def flow_row_to_record(flow: Any) -> dict[str, Any]:
    """Rebuild a FlowRecord-like dict (docs/CONTRACT.md) from a ``flows`` row.

    Works on ORM ``Flow`` objects and on ``Row`` results of :data:`RECORD_COLUMNS`. ``None``
    values are omitted, like the ingest path (``model_dump(exclude_none=True)``).
    """
    rec: dict[str, Any] = {
        "flow_start_ms": _ms(flow.flow_start),
        "flow_end_ms": _ms(flow.flow_end),
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "protocol": flow.protocol,
        "ip_version": flow.ip_version,
        "src_mac": flow.src_mac,
        "bidirectional_packets": flow.packets,
        "bidirectional_bytes": flow.bytes,
        "src2dst_packets": flow.src2dst_packets,
        "src2dst_bytes": flow.src2dst_bytes,
        "dst2src_packets": flow.dst2src_packets,
        "dst2src_bytes": flow.dst2src_bytes,
        "duration_ms": flow.duration_ms,
        "application_name": flow.application,
        "requested_server_name": flow.server_name,
        "features": dict(flow.features) if flow.features else None,
    }
    return {k: v for k, v in rec.items() if v is not None}


# ------------------------------------------------------------------ eligibility
def eligible_condition(since: datetime) -> ColumnElement[bool]:
    """Flows the baseline may learn from: recent and not flagged by Tier 1 / Tier 2."""
    return and_(
        Flow.received_at >= since,
        or_(Flow.verdict.in_(("benign", "unknown")), Flow.tier == "anomaly"),
    )


# ------------------------------------------------------------------ model
def build_pipeline():
    import numpy as np  # noqa: PLC0415 - heavy imports only where needed
    from sklearn.ensemble import IsolationForest  # noqa: PLC0415
    from sklearn.pipeline import Pipeline  # noqa: PLC0415
    from sklearn.preprocessing import FunctionTransformer  # noqa: PLC0415

    return Pipeline(
        [
            ("asinh", FunctionTransformer(np.arcsinh)),
            ("iforest", IsolationForest(n_estimators=100, random_state=42)),
        ]
    )


def features_of(records: Iterable[Mapping[str, Any]]):
    from cybertron_ml.features import from_flow_records  # noqa: PLC0415

    return from_flow_records(records)


def fit_baseline(records: Sequence[Mapping[str, Any]], fpr: float) -> tuple[Any, float]:
    """Train a device baseline on FlowRecords; returns ``(pipeline, threshold)``.

    ``threshold`` is the ``fpr`` quantile of the training scores (score < threshold =
    unusual for this device), so about ``fpr`` of the device's normal traffic is flagged.
    """
    import numpy as np  # noqa: PLC0415

    X = features_of(records)  # noqa: N806 - ML convention
    pipe = build_pipeline()
    pipe.fit(X)
    threshold = float(np.quantile(pipe.score_samples(X), fpr))
    return pipe, threshold


def dump_model(model: Any) -> bytes:
    import joblib  # noqa: PLC0415

    buf = io.BytesIO()
    joblib.dump(model, buf, compress=3)
    return buf.getvalue()


def load_model(blob: bytes) -> Any:
    import joblib  # noqa: PLC0415

    # Trusted: produced by this console's own worker and stored in its own database.
    return joblib.load(io.BytesIO(blob))


def feature_version() -> str:
    from cybertron_ml.features import FEATURE_VERSION  # noqa: PLC0415

    return FEATURE_VERSION


# ------------------------------------------------------------------ API view
def baseline_view(row: Any | None, min_flows: int) -> dict[str, Any]:
    """The ``baseline`` object of ``GET /agents`` (``row`` may be None = nothing yet)."""
    if row is None:
        return {
            "status": "learning",
            "eligible_flows": 0,
            "min_flows": min_flows,
            "progress": 0.0,
            "trained_at": None,
            "version": 0,
        }
    active = row.status == "active"
    eligible = int(row.eligible_flows or 0)
    progress = 1.0 if active else min(1.0, eligible / min_flows if min_flows > 0 else 1.0)
    return {
        "status": "active" if active else "learning",
        "eligible_flows": eligible,
        "min_flows": min_flows,
        "progress": round(progress, 4),
        "trained_at": as_utc(row.trained_at),
        "version": int(row.version or 0),
    }


# ------------------------------------------------------------------ training cycle
@dataclass(frozen=True)
class TrainResult:
    agent_id: uuid.UUID
    n_train: int
    threshold: float
    version: int
    duration_s: float


def needs_training(row: DeviceBaseline, eligible: int, s: Settings, now: datetime) -> bool:
    if eligible < s.baseline_min_flows:
        return False
    trained_at = as_utc(row.trained_at)
    if row.status != "active" or trained_at is None:
        return True
    if row.feature_version != feature_version():
        return True
    return now - trained_at >= timedelta(hours=s.baseline_retrain_hours)


def train_agent(
    sessions: sessionmaker[Session],
    agent_id: uuid.UUID,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> TrainResult | None:
    """(Re)train one agent's baseline. Returns None when it has no eligible flows."""
    s = settings or get_settings()
    now = now or datetime.now(UTC)
    since = now - timedelta(days=s.baseline_window_days)
    with sessions() as session:
        rows = session.execute(
            select(*RECORD_COLUMNS)
            .where(Flow.agent_id == agent_id, eligible_condition(since))
            .order_by(Flow.received_at.desc(), Flow.id.desc())
            .limit(s.baseline_max_flows)
        ).all()
    records = [flow_row_to_record(r) for r in rows]
    if not records:
        return None

    started = time.monotonic()
    model, threshold = fit_baseline(records, s.baseline_fpr)
    blob = dump_model(model)
    duration = time.monotonic() - started

    with sessions() as session:
        row = session.get(DeviceBaseline, agent_id)
        if row is None:  # agent deleted meanwhile
            return None
        row.model = blob
        row.threshold = threshold
        row.n_train = len(records)
        row.status = "active"
        row.feature_version = feature_version()
        row.trained_at = now
        row.version = int(row.version or 0) + 1
        version = row.version
        session.commit()
    log.info(
        "device baseline trained: agent=%s n_train=%d threshold=%.4f version=%d "
        "duration=%.2fs model=%dKB",
        agent_id,
        len(records),
        threshold,
        version,
        duration,
        len(blob) // 1024,
    )
    return TrainResult(agent_id, len(records), threshold, version, duration)


def run_baseline_cycle(
    sessions: sessionmaker[Session],
    settings: Settings | None = None,
    now: datetime | None = None,
) -> list[TrainResult]:
    """Refresh eligible-flow counts for every active agent and (re)train baselines that are due."""
    s = settings or get_settings()
    now = now or datetime.now(UTC)
    since = now - timedelta(days=s.baseline_window_days)
    due: list[uuid.UUID] = []
    with sessions() as session:
        counts = dict(
            session.execute(
                select(Flow.agent_id, func.count())
                .where(eligible_condition(since))
                .group_by(Flow.agent_id)
            ).all()
        )
        agents = session.execute(
            select(Agent.id, Agent.user_id).where(Agent.revoked_at.is_(None))
        ).all()
        existing = {b.agent_id: b for b in session.scalars(select(DeviceBaseline)).all()}
        for agent_id, user_id in agents:
            n = int(counts.get(agent_id, 0))
            row = existing.get(agent_id)
            if row is None:
                row = DeviceBaseline(
                    agent_id=agent_id,
                    user_id=user_id,
                    status="learning",
                    eligible_flows=0,
                    n_train=0,
                    feature_version="",
                    version=0,
                )
                session.add(row)
            row.eligible_flows = n
            if needs_training(row, n, s, now):
                due.append(agent_id)
        session.commit()

    results: list[TrainResult] = []
    for agent_id in due:
        try:
            result = train_agent(sessions, agent_id, s, now)
        except Exception:  # noqa: BLE001 - one bad device must not stop the others
            log.exception("device baseline training failed for agent %s", agent_id)
            continue
        if result is not None:
            results.append(result)
    return results
