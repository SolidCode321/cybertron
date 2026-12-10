import uuid
from datetime import datetime

from sqlalchemy import Boolean, ForeignKey, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models.base import created_at_col, uuid_pk

RULE_ACTIONS = ("allow", "deny")
RULE_FIELDS = ("dst_ip", "src_ip", "dst_port", "server_name")
RULE_SOURCES = ("manual", "promoted")


class Rule(Base):
    """Tier-1 allow/deny rule. ``user_id`` NULL means a global rule for every tenant."""

    __tablename__ = "rules"

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True
    )
    # NULL = every device of the user (always NULL for global rules).
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("agents.id", ondelete="CASCADE", name="fk_rules_agent_id_agents"),
        nullable=True,
        index=True,
    )
    action: Mapped[str] = mapped_column(String(8), nullable=False)
    field: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = created_at_col()
