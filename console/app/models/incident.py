import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models.base import created_at_col, uuid_pk

JsonB = JSON().with_variant(JSONB(), "postgresql")
INCIDENT_STATUSES = ("open", "auto_closed", "escalated", "resolved", "false_positive")


class Incident(Base):
    """Related alerts of one household, triaged and investigated (docs/CONTRACT.md Phase 4)."""

    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_user_last", "user_id", "last_seen"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    verdict: Mapped[str] = mapped_column(String(16), nullable=False, default="uncertain")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    title: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    summary: Mapped[str] = mapped_column(String(600), nullable=False, default="")
    attack: Mapped[list[str]] = mapped_column(JsonB, nullable=False, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    agent_ids: Mapped[list[str]] = mapped_column(JsonB, nullable=False, default=list)
    entities: Mapped[dict[str, Any]] = mapped_column(JsonB, nullable=False, default=dict)
    report: Mapped[dict[str, Any]] = mapped_column(JsonB, nullable=False, default=dict)
    notified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pinned: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)  # user reopened
    dirty: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    analysed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ResponseAction(Base):
    __tablename__ = "response_actions"
    __table_args__ = (Index("ix_response_actions_agent_status", "agent_id", "status"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JsonB, nullable=False, default=dict)
    # pending -> sent -> done | failed | refused
    status: Mapped[str] = mapped_column(String(12), nullable=False, default="pending")
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = created_at_col()
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[dict[str, Any] | None] = mapped_column(JsonB, nullable=True)


class EntityFeedback(Base):
    """An entity (ip:/domain:/exe:/file: key) the household called a false positive."""

    __tablename__ = "entity_feedback"
    __table_args__ = (UniqueConstraint("user_id", "entity", name="uq_entity_feedback"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    entity: Mapped[str] = mapped_column(String(600), nullable=False)
    created_at: Mapped[datetime] = created_at_col()
