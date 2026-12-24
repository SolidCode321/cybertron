"""Data retention (docs/CONTRACT.md "Data retention"). Run hourly by the worker.

- flows and host events older than ``FLOW_RETENTION_DAYS`` (by ``received_at``); alerts that
  pointed at them keep working with ``flow_id = NULL``;
- alerts older than ``ALERT_RETENTION_DAYS``;
- flows and alerts of households whose plan keeps less history (app.core.plans), never
  longer than the global limits above;
- used or expired enrollment tokens, invites and emailed account tokens older than
  ``TOKEN_RETENTION_DAYS`` (7);
- incidents and response actions with the alerts' limits;
- audit events older than ``AUDIT_RETENTION_DAYS`` (365);
- removed devices (name, addresses, learned normal) once their last alerts have expired.

``erase_agent`` and ``trim_dead_letters`` are the other two places personal data is erased.

Deletes are batched (at most ``batch_size`` rows per statement, one commit per batch) so a
large backlog never holds long locks. Pure w.r.t. the session: unit-tested on SQLite.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, delete, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.plans import PLANS
from app.models import (
    Agent,
    Alert,
    AuditEvent,
    DeviceBaseline,
    EnrollmentToken,
    Flow,
    HostBaseline,
    HostEvent,
    Incident,
    Invite,
    ResponseAction,
    User,
    UserToken,
)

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
        if model is Incident:
            for child in (Alert, ResponseAction):
                session.execute(
                    update(child)
                    .where(child.incident_id.in_(ids))
                    .values(incident_id=None)
                    .execution_options(synchronize_session=False)
                )
        n = session.execute(
            delete(model).where(model.id.in_(ids)).execution_options(synchronize_session=False)
        ).rowcount
        session.commit()
        total += n or 0
        if not n or n < batch_size:
            return total


def erase_agent(session: Session, agent_id: uuid.UUID) -> None:
    """Delete one device and everything recorded about it. The caller commits.

    Explicit deletes: Postgres would cascade, SQLite (tests) does not enforce FKs."""
    of_agent = select(Alert.incident_id).where(
        Alert.agent_id == agent_id, Alert.incident_id.is_not(None)
    )
    incident_ids = set(session.scalars(of_agent))
    for model in (Alert, Flow, HostEvent, HostBaseline, DeviceBaseline, ResponseAction):
        session.execute(delete(model).where(model.agent_id == agent_id))
    # An incident may span devices: keep it only while another device still has alerts in it,
    # and have the analyst rewrite its report without this one.
    shared = set(
        session.scalars(select(Alert.incident_id).where(Alert.incident_id.in_(incident_ids)))
    )
    session.execute(delete(Incident).where(Incident.id.in_(incident_ids - shared)))
    for inc in session.scalars(select(Incident).where(Incident.id.in_(shared))):
        inc.agent_ids = [a for a in inc.agent_ids if a != str(agent_id)]
        inc.dirty = True
    session.execute(
        update(EnrollmentToken).where(EnrollmentToken.agent_id == agent_id).values(agent_id=None)
    )
    session.execute(delete(Agent).where(Agent.id == agent_id))


def trim_dead_letters(client: Any, settings: Settings, now: datetime | None = None) -> None:
    """Undeliverable batches still hold connection data: drop them after TOKEN_RETENTION_DAYS."""
    cutoff = (now or datetime.now(UTC)) - timedelta(days=settings.token_retention_days)
    for stream in (settings.flow_dead_letter_stream, settings.host_dead_letter_stream):
        client.xtrim(stream, minid=int(cutoff.timestamp() * 1000), approximate=False)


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
        "host_events": _delete_batched(
            session,
            HostEvent,
            HostEvent.received_at < now - timedelta(days=s.flow_retention_days),
            batch_size,
        ),
        "alerts": _delete_batched(
            session,
            Alert,
            Alert.created_at < now - timedelta(days=s.alert_retention_days),
            batch_size,
        ),
        "incidents": _delete_batched(
            session,
            Incident,
            Incident.last_seen < now - timedelta(days=s.alert_retention_days),
            batch_size,
        ),
        "response_actions": _delete_batched(
            session,
            ResponseAction,
            ResponseAction.created_at < now - timedelta(days=s.alert_retention_days),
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
        "user_tokens": _delete_batched(
            session,
            UserToken,
            (UserToken.created_at < token_cutoff)
            & or_(UserToken.used_at.is_not(None), UserToken.expires_at < now),
            batch_size,
        ),
        "audit_events": _delete_batched(
            session,
            AuditEvent,
            AuditEvent.created_at < now - timedelta(days=s.audit_retention_days),
            batch_size,
        ),
    }
    for plan, limits in PLANS.items():
        days = limits["history_days"]
        owners = select(User.id).where(User.plan == plan)
        if days < s.flow_retention_days:
            counts["flows"] += _delete_batched(
                session,
                Flow,
                Flow.user_id.in_(owners) & (Flow.received_at < now - timedelta(days=days)),
                batch_size,
            )
        if days < s.flow_retention_days:
            counts["host_events"] += _delete_batched(
                session,
                HostEvent,
                HostEvent.user_id.in_(owners)
                & (HostEvent.received_at < now - timedelta(days=days)),
                batch_size,
            )
        if days < s.alert_retention_days:
            counts["incidents"] += _delete_batched(
                session,
                Incident,
                Incident.user_id.in_(owners) & (Incident.last_seen < now - timedelta(days=days)),
                batch_size,
            )
            counts["response_actions"] += _delete_batched(
                session,
                ResponseAction,
                ResponseAction.user_id.in_(owners)
                & (ResponseAction.created_at < now - timedelta(days=days)),
                batch_size,
            )
            counts["alerts"] += _delete_batched(
                session,
                Alert,
                Alert.user_id.in_(owners)
                & (
                    func.coalesce(Alert.last_seen_at, Alert.created_at) < now - timedelta(days=days)
                ),
                batch_size,
            )
    gone = session.scalars(
        select(Agent.id).where(Agent.revoked_at < now - timedelta(days=s.alert_retention_days))
    ).all()
    for agent_id in gone:
        erase_agent(session, agent_id)
        session.commit()
    counts["agents"] = len(gone)
    return counts
