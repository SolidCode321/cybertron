import uuid
from datetime import datetime

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, LargeBinary, String, Uuid, text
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
    # Baseline method of ``model`` (migration 0008): "m2" = arcsinh -> StandardScaler ->
    # Mahalanobis (Ledoit-Wolf) + seen-services set; "iforest" = the original IsolationForest.
    # A row whose algo is not the current one is retrained on the next cycle.
    algo: Mapped[str] = mapped_column(
        String(16), nullable=False, default="", server_default=text("'iforest'")
    )
    # Seen services over the whole training window: sorted [[protocol, min(src, dst port)], ...]
    # (None for "iforest" baselines, which have no novelty check).
    services: Mapped[list | None] = mapped_column(JSON, nullable=True)
