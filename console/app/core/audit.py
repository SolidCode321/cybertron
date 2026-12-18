"""Household audit log helper (docs/CONTRACT.md "Audit log"). The caller commits."""

import uuid

from fastapi import Request
from sqlalchemy.orm import Session

from app.core import ratelimit
from app.models import AuditEvent


def record(
    db: Session,
    owner_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    action: str,
    target: str | None = None,
    request: Request | None = None,
    **meta: object,
) -> None:
    db.add(
        AuditEvent(
            owner_id=owner_id,
            actor_id=actor_id,
            action=action,
            target=target[:320] if target else None,
            ip=ratelimit.client_ip(request) if request is not None else None,
            meta=meta or None,
        )
    )
