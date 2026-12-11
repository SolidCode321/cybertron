"""Per-device adaptive anomaly baseline (docs/CONTRACT.md, Phase 1c-c, method "M2").

Tier 3 learns each device's *own* normal traffic instead of relying only on the global
IsolationForest trained on CIC-IDS2017. The worker calls :func:`run_baseline_cycle` every
``BASELINE_INTERVAL_MIN`` minutes:

* eligible flows of an agent = received in the last ``BASELINE_WINDOW_DAYS`` and not flagged
  by Tier 1 or Tier 2 (verdict benign/unknown, or tier ``anomaly``: anomaly-only flags are
  exactly what the baseline must learn to accept);
* once an agent has ``BASELINE_MIN_FLOWS`` eligible flows (and again every
  ``BASELINE_RETRAIN_HOURS``, or when its ``algo`` is not the current one) the most recent
  ``BASELINE_MAX_FLOWS`` of them are taken oldest-first; the **poisoning guard** drops flows
  whose (src_ip, dst_ip) pair had a Tier-1/2 flag within +-``BASELINE_POISON_MARGIN_S``;
* ``Pipeline(arcsinh, StandardScaler, MahalanobisNovelty)`` is fitted on the oldest
  ``1 - BASELINE_VAL_FRACTION`` and ``threshold`` = the ``max(BASELINE_FPR, 1/n_val)`` quantile
  of the scores of the newest ``BASELINE_VAL_FRACTION`` (the model is *not* refitted on 100%);
* the **seen-services** set ``{(protocol, min(src_port, dst_port))}`` of the whole training
  window is stored with the baseline; Tier 3 also flags flows of a never-seen service.

Training happens outside any database transaction (read, close, fit, then write).
"""

from __future__ import annotations

import bisect
import io
import logging
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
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
def current_algo() -> str:
    from cybertron_ml.baseline_models import BASELINE_ALGO  # noqa: PLC0415

    return BASELINE_ALGO


def build_pipeline():
    """``Pipeline(arcsinh -> StandardScaler -> MahalanobisNovelty)`` (method M2)."""
    from cybertron_ml.baseline_models import build_baseline_pipeline  # noqa: PLC0415

    return build_baseline_pipeline()


def features_of(records: Iterable[Mapping[str, Any]]):
    from cybertron_ml.features import from_flow_records  # noqa: PLC0415

    return from_flow_records(records)


def service_of(record: Mapping[str, Any]) -> tuple[int, int] | None:
    """``(protocol, min(src_port, dst_port))`` of a FlowRecord (None if a field is missing)."""
    from cybertron_ml.baseline_models import service_key  # noqa: PLC0415

    return service_key(record.get("protocol"), record.get("src_port"), record.get("dst_port"))


def services_of(records: Iterable[Mapping[str, Any]]) -> list[list[int]]:
    """Sorted, JSON-friendly seen-services list ``[[protocol, port], ...]``."""
    keys = {k for k in (service_of(r) for r in records) if k is not None}
    return [list(k) for k in sorted(keys)]


@dataclass
class FittedBaseline:
    model: Any  # sklearn Pipeline exposing score_samples (higher = more normal)
    threshold: float
    services: list[list[int]]
    n_fit: int
    n_val: int
    q_eff: float
    val_scores: Any = field(default=None, repr=False)


def fit_baseline(
    records: Sequence[Mapping[str, Any]], fpr: float, val_fraction: float = 0.2
) -> FittedBaseline:
    """Train a device baseline on *oldest-first* FlowRecords.

    The pipeline is fitted on the oldest ``1 - val_fraction`` of ``records``; ``threshold`` is
    the ``q_eff = max(fpr, 1 / n_val)`` quantile of the scores of the newest ``val_fraction``
    (score < threshold = unusual for this device), so about ``fpr`` of the device's *future*
    normal traffic is flagged. ``services`` covers the whole window.
    """
    import numpy as np  # noqa: PLC0415

    if not 0.0 < val_fraction < 1.0:
        raise ValueError("val_fraction must be between 0 and 1")
    n = len(records)
    if n < 3:
        raise ValueError(f"need at least 3 flows to fit a baseline, got {n}")
    k = min(max(round(n * (1.0 - val_fraction)), 2), n - 1)
    X = features_of(records)  # noqa: N806 - ML convention
    pipe = build_pipeline()
    pipe.fit(X[:k])
    val_scores = pipe.score_samples(X[k:])
    q_eff = min(1.0, max(float(fpr), 1.0 / (n - k)))
    threshold = float(np.quantile(val_scores, q_eff))
    return FittedBaseline(pipe, threshold, services_of(records), k, n - k, q_eff, val_scores)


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
    n_excluded: int = 0  # dropped by the poisoning guard
    n_services: int = 0


# Below this many usable flows (after the poisoning guard) no baseline is fitted.
MIN_FIT_FLOWS = 10


def needs_training(row: DeviceBaseline, eligible: int, s: Settings, now: datetime) -> bool:
    if eligible < s.baseline_min_flows:
        return False
    trained_at = as_utc(row.trained_at)
    if row.status != "active" or trained_at is None:
        return True
    if row.feature_version != feature_version() or row.algo != current_algo():
        return True  # feature space or method changed: retrain once (e.g. iforest -> m2)
    return now - trained_at >= timedelta(hours=s.baseline_retrain_hours)


FLAGGED_TIERS = ("rules", "ml")


def poisoned_mask(
    rows: Sequence[Any], flagged: Iterable[tuple[str, str, datetime]], margin_s: float
) -> list[bool]:
    """True for each row whose (src_ip, dst_ip) pair - either direction - had a Tier-1/2 flag
    within +-``margin_s`` of the row's ``received_at`` (the poisoning guard)."""
    times: dict[frozenset, list[float]] = {}
    for src, dst, at in flagged:
        times.setdefault(frozenset((src, dst)), []).append(as_utc(at).timestamp())  # type: ignore[union-attr]
    for ts in times.values():
        ts.sort()
    out = []
    for r in rows:
        ts = times.get(frozenset((r.src_ip, r.dst_ip)))
        if not ts:
            out.append(False)
            continue
        t = as_utc(r.received_at).timestamp()  # type: ignore[union-attr]
        i = bisect.bisect_left(ts, t - margin_s)
        out.append(i < len(ts) and ts[i] <= t + margin_s)
    return out


def load_training_records(
    session: Session, agent_id: uuid.UUID, s: Settings, now: datetime
) -> tuple[list[dict[str, Any]], int]:
    """The agent's training window, oldest first, after the poisoning guard.

    Returns ``(records, n_excluded)``.
    """
    since = now - timedelta(days=s.baseline_window_days)
    rows = session.execute(
        select(*RECORD_COLUMNS, Flow.received_at)
        .where(Flow.agent_id == agent_id, eligible_condition(since))
        .order_by(Flow.received_at.desc(), Flow.id.desc())
        .limit(s.baseline_max_flows)
    ).all()
    rows.reverse()  # oldest first: the validation slice must be the newest flows
    if not rows:
        return [], 0
    margin = timedelta(seconds=float(s.baseline_poison_margin_s))
    lo = as_utc(rows[0].received_at) - margin  # type: ignore[operator]
    hi = as_utc(rows[-1].received_at) + margin  # type: ignore[operator]
    flagged = session.execute(
        select(Flow.src_ip, Flow.dst_ip, Flow.received_at).where(
            Flow.agent_id == agent_id,
            Flow.received_at >= lo,
            Flow.received_at <= hi,
            Flow.verdict.in_(("malicious", "suspicious")),
            Flow.tier.in_(FLAGGED_TIERS),
        )
    ).all()
    mask = poisoned_mask(rows, flagged, float(s.baseline_poison_margin_s)) if flagged else []
    kept = [r for r, bad in zip(rows, mask, strict=True) if not bad] if mask else rows
    return [flow_row_to_record(r) for r in kept], len(rows) - len(kept)


def train_agent(
    sessions: sessionmaker[Session],
    agent_id: uuid.UUID,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> TrainResult | None:
    """(Re)train one agent's baseline. Returns None when it has too few usable flows."""
    s = settings or get_settings()
    now = now or datetime.now(UTC)
    with sessions() as session:
        records, n_excluded = load_training_records(session, agent_id, s, now)
    if len(records) < MIN_FIT_FLOWS:
        if records or n_excluded:
            log.warning(
                "device baseline of agent %s not trained: %d usable flows (%d excluded by "
                "the poisoning guard)",
                agent_id,
                len(records),
                n_excluded,
            )
        return None

    started = time.monotonic()
    fitted = fit_baseline(records, s.baseline_fpr, s.baseline_val_fraction)
    blob = dump_model(fitted.model)
    duration = time.monotonic() - started

    with sessions() as session:
        row = session.get(DeviceBaseline, agent_id)
        if row is None:  # agent deleted meanwhile
            return None
        row.model = blob
        row.threshold = fitted.threshold
        row.services = fitted.services
        row.algo = current_algo()
        row.n_train = len(records)
        row.status = "active"
        row.feature_version = feature_version()
        row.trained_at = now
        row.version = int(row.version or 0) + 1
        version = row.version
        session.commit()
    log.info(
        "device baseline trained: agent=%s algo=%s n_train=%d (fit=%d val=%d, %d excluded by "
        "poisoning guard) threshold=%.4f q=%.4f services=%d version=%d duration=%.2fs model=%dKB",
        agent_id,
        current_algo(),
        len(records),
        fitted.n_fit,
        fitted.n_val,
        n_excluded,
        fitted.threshold,
        fitted.q_eff,
        len(fitted.services),
        version,
        duration,
        len(blob) // 1024,
    )
    return TrainResult(
        agent_id,
        len(records),
        fitted.threshold,
        version,
        duration,
        n_excluded,
        len(fitted.services),
    )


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
                    algo="",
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
