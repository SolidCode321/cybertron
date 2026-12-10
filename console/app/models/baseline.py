import uuid
from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, LargeBinary, String, Uuid
from sqlalchemy.orm import Mapped, deferred, mapped_column

from app.core.db import Base

BASELINE_STATUSES = ("learning", "active")


class DeviceBaseline(Base):
    """Per-device Tier-3 anomaly baseline (docs/CONTRACT.md, Phase 1c-c). One row per agent."""

    __tablename__ = "device_baselines"

    agent_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="learning")
    eligible_flows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    n_train: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    # joblib bytes of an sklearn Pipeline exposing score_samples(); loaded only on demand.
    model: Mapped[bytes | None] = deferred(mapped_column(LargeBinary, nullable=True))
    feature_version: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    trained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
