import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    false,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models.base import BigIntPK, utcnow


class Flow(Base):
    """One bidirectional flow record shipped by an agent, plus its detection verdict."""

    __tablename__ = "flows"
    __table_args__ = (
        Index("ix_flows_user_flow_start", "user_id", "flow_start"),
        Index("ix_flows_agent_flow_start", "agent_id", "flow_start"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )  # indexed for retention cleanup
    flow_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    flow_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[int] = mapped_column(Integer, nullable=False)
    ip_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    src_mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    packets: Mapped[int] = mapped_column(BigInteger, nullable=False)
    bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    src2dst_packets: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    src2dst_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    dst2src_packets: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    dst2src_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    application: Mapped[str | None] = mapped_column(String(128), nullable=True)
    server_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    features: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # Owning process reported by the agent: {pid, name, exe}.
    process: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    verdict: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    tier: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # CT3-01: an allow rule matched ("marked as fine by you"). The verdict above is still the
    # real one from the other tiers; such flows never raise an alert.
    allowed_by_rule: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
