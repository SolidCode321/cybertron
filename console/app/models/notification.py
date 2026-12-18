import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Uuid, true
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models.base import created_at_col

DIGESTS = ("off", "daily", "weekly")


class NotificationPrefs(Base):
    """Per-person notification choices. No row = the defaults (email alerts on, weekly)."""

    __tablename__ = "notification_prefs"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    email_alerts: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    digest: Mapped[str] = mapped_column(
        String(8), nullable=False, default="weekly", server_default="weekly"
    )


class Webhook(Base):
    """One webhook per household (``owner_id``); ``secret`` signs every body (HMAC-SHA256)."""

    __tablename__ = "webhooks"

    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    secret: Mapped[str] = mapped_column(String(128), nullable=False)
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    created_at: Mapped[datetime] = created_at_col()
    last_status: Mapped[str | None] = mapped_column(String(40))
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
