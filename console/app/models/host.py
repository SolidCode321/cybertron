import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models.base import BigIntPK, utcnow

JsonB = JSON().with_variant(JSONB(), "postgresql")


class HostEvent(Base):
    """One process / file observation shipped by an agent (docs/CONTRACT.md, Phase 3)."""

    __tablename__ = "host_events"
    __table_args__ = (
        Index("ix_host_events_user_ts", "user_id", "ts"),
        Index("ix_host_events_agent_ts", "agent_id", "ts"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JsonB, nullable=False)
    verdict: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    tier: Mapped[str | None] = mapped_column(String(16), nullable=True)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)


class HostBaseline(Base):
    """Per-agent learned normal: (parent>name) pairs and exe paths seen."""

    __tablename__ = "host_baseline"
    __table_args__ = (UniqueConstraint("agent_id", "key_type", "key", name="uq_host_baseline"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    agent_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    key_type: Mapped[str] = mapped_column(String(8), nullable=False)  # 'pair' | 'exe'
    key: Mapped[str] = mapped_column(String(600), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
