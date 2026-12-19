"""Host (process + file) detection: host_events, host_baseline, flow process, alert detail

Revision ID: 0012_host_events
Revises: 0011_google_sso
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0012_host_events"
down_revision: str | None = "0011_google_sso"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONT = sa.JSON().with_variant(JSONB(), "postgresql")
BIGPK = sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    op.create_table(
        "host_events",
        sa.Column("id", BIGPK, primary_key=True, autoincrement=True),
        sa.Column(
            "user_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "agent_id", sa.Uuid, sa.ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("data", JSONT, nullable=False),
        sa.Column("verdict", sa.String(16), nullable=False, server_default="unknown"),
        sa.Column("tier", sa.String(16), nullable=True),
        sa.Column("score", sa.Float, nullable=True),
    )
    op.create_index("ix_host_events_user_ts", "host_events", ["user_id", "ts"])
    op.create_index("ix_host_events_agent_ts", "host_events", ["agent_id", "ts"])
    op.create_table(
        "host_baseline",
        sa.Column("id", BIGPK, primary_key=True, autoincrement=True),
        sa.Column(
            "agent_id", sa.Uuid, sa.ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("key_type", sa.String(8), nullable=False),
        sa.Column("key", sa.String(600), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("count", sa.Integer, nullable=False, server_default="1"),
        sa.UniqueConstraint("agent_id", "key_type", "key", name="uq_host_baseline"),
    )
    op.add_column("flows", sa.Column("process", sa.JSON, nullable=True))
    op.add_column("alerts", sa.Column("detail", sa.JSON, nullable=True))


def downgrade() -> None:
    op.drop_column("alerts", "detail")
    op.drop_column("flows", "process")
    op.drop_table("host_baseline")
    op.drop_index("ix_host_events_agent_ts", table_name="host_events")
    op.drop_index("ix_host_events_user_ts", table_name="host_events")
    op.drop_table("host_events")
