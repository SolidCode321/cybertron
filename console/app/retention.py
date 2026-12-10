"""Data retention (docs/CONTRACT.md "Data retention"). Run hourly by the worker.

- flows older than ``FLOW_RETENTION_DAYS`` (by ``received_at``); alerts that pointed at them
  keep working with ``flow_id = NULL``;
- alerts older than ``ALERT_RETENTION_DAYS``;
- used or expired enrollment tokens and invites older than ``TOKEN_RETENTION_DAYS`` (7).

Deletes are batched (at most ``batch_size`` rows per statement, one commit per batch) so a
large backlog never holds long locks. Pure w.r.t. the session: unit-tested on SQLite.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, delete, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models import Alert, EnrollmentToken, Flow, Invite

log = logging.getLogger("cybertron.retention")

BATCH_SIZE = 10_000


def _delete_batched(
    session: Session, model: Any, condition: ColumnElement[bool], batch_size: int
) -> int:
    total = 0
    while True:
        ids = select(model.id).where(condition).limit(batch_size).scalar_subquery()
        if model is Flow:
            # Postgres does this via ON DELETE SET NULL; done explicitly so SQLite (no FK
            # enforcement by default) behaves the same.
            session.execute(
                update(Alert)
                .where(Alert.flow_id.in_(ids))
                .values(flow_id=None)
                .execution_options(synchronize_session=False)
            )
        n = session.execute(
            delete(model).where(model.id.in_(ids)).execution_options(synchronize_session=False)
        ).rowcount
        session.commit()
        total += n or 0
        if not n or n < batch_size:
            return total


def run_cleanup(
    session: Session,
    settings: Settings | None = None,
    now: datetime | None = None,
    batch_size: int = BATCH_SIZE,
) -> dict[str, int]:
    """Delete expired data. Returns counts per table."""
    s = settings or get_settings()
    now = now or datetime.now(UTC)
    token_cutoff = now - timedelta(days=s.token_retention_days)
    counts = {
        "flows": _delete_batched(
            session,
            Flow,
            Flow.received_at < now - timedelta(days=s.flow_retention_days),
            batch_size,
        ),
        "alerts": _delete_batched(
            session,
            Alert,
            Alert.created_at < now - timedelta(days=s.alert_retention_days),
            batch_size,
        ),
        "enrollment_tokens": _delete_batched(
            session,
            EnrollmentToken,
            (EnrollmentToken.created_at < token_cutoff)
            & or_(EnrollmentToken.used_at.is_not(None), EnrollmentToken.expires_at < now),
            batch_size,
        ),
        "invites": _delete_batched(
            session,
            Invite,
            (Invite.created_at < token_cutoff)
            & or_(Invite.used_at.is_not(None), Invite.expires_at < now),
            batch_size,
        ),
    }
    return counts
