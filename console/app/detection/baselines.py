"""Worker-side cache of per-device Tier-3 baselines (docs/CONTRACT.md, Phase 1c-c).

Each agent's ``device_baselines`` row is checked at most every ``ttl`` seconds; the model
bytes are only (re)loaded when the row's ``version`` changes. Load problems are logged and
the agent falls back to the global anomaly model.

Both baseline methods load during the transition: an ``m2`` row carries its seen-services set
(Tier 3 then also flags never-seen services); an older ``iforest`` row (``services`` NULL) still
scores by shape only until the next cycle retrains it as ``m2``.
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import DeviceBaseline

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ActiveBaseline:
    agent_id: uuid.UUID
    version: int
    threshold: float
    model: Any  # exposes score_samples(X) (higher = more normal)
    # Seen (protocol, service port) pairs; None = no novelty check (pre-m2 baseline).
    services: frozenset[tuple[int, int]] | None = None
    algo: str = ""


class BaselineCache:
    def __init__(self, ttl: float = 60.0, clock=time.monotonic) -> None:
        self.ttl = ttl
        self._clock = clock
        self._entries: dict[uuid.UUID, tuple[float, ActiveBaseline | None]] = {}
        self.loads = 0  # number of model deserialisations (observability/tests)

    def invalidate(self, agent_id: uuid.UUID | None = None) -> None:
        if agent_id is None:
            self._entries.clear()
        else:
            self._entries.pop(agent_id, None)

    def get(self, session: Session, agent_id: uuid.UUID | str) -> ActiveBaseline | None:
        """The agent's active baseline, or None (still learning / none / unusable)."""
        if not isinstance(agent_id, uuid.UUID):
            agent_id = uuid.UUID(str(agent_id))
        now = self._clock()
        cached = self._entries.get(agent_id)
        if cached is not None and now - cached[0] < self.ttl:
            return cached[1]
        previous = cached[1] if cached is not None else None
        entry = self._load(session, agent_id, previous)
        self._entries[agent_id] = (now, entry)
        return entry

    def _load(
        self, session: Session, agent_id: uuid.UUID, previous: ActiveBaseline | None
    ) -> ActiveBaseline | None:
        row = session.execute(
            select(
                DeviceBaseline.status,
                DeviceBaseline.version,
                DeviceBaseline.threshold,
                DeviceBaseline.feature_version,
                DeviceBaseline.algo,
                DeviceBaseline.services,
            ).where(DeviceBaseline.agent_id == agent_id)
        ).first()
        if row is None or row.status != "active" or row.threshold is None:
            return None
        if previous is not None and previous.version == row.version:
            return previous
        try:
            from app.baseline import feature_version, load_model  # noqa: PLC0415

            if row.feature_version != feature_version():
                log.warning(
                    "baseline of agent %s has feature_version %r; using the global model",
                    agent_id,
                    row.feature_version,
                )
                return None
            blob = session.scalar(
                select(DeviceBaseline.model).where(DeviceBaseline.agent_id == agent_id)
            )
            if not blob:
                return None
            model = load_model(blob)
            if not callable(getattr(model, "score_samples", None)):
                raise TypeError("baseline model has no score_samples()")
            services = (
                frozenset((int(p), int(port)) for p, port in row.services)
                if row.services is not None
                else None
            )
        except Exception:  # noqa: BLE001 - never stop scoring over a baseline
            log.exception("cannot load baseline v%s of agent %s", row.version, agent_id)
            return None
        self.loads += 1
        log.info("loaded device baseline v%d (%s) for agent %s", row.version, row.algo, agent_id)
        return ActiveBaseline(
            agent_id, int(row.version), float(row.threshold), model, services, row.algo or ""
        )
