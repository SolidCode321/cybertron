"""Security hardening: invites table, indexes for retention cleanup

Revision ID: 0003_security
Revises: 0002_ux_scoping
Create Date: 2026-12-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_security"
down_revision: str | None = "0002_ux_scoping"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "invites",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("expires_at", TS, nullable=False),
        sa.Column("used_at", TS, nullable=True),
        sa.Column(
            "used_by_user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL", name="fk_invites_used_by_user_id_users"),
            nullable=True,
        ),
    )
    op.create_index("ix_invites_user_id", "invites", ["user_id"])
    # Retention cleanup deletes flows by age, and ON DELETE SET NULL on alerts.flow_id needs
    # an index on the referencing column (otherwise every deleted flow scans alerts).
    op.create_index("ix_flows_received_at", "flows", ["received_at"])
    op.create_index("ix_alerts_flow_id", "alerts", ["flow_id"])


def downgrade() -> None:
    op.drop_index("ix_alerts_flow_id", table_name="alerts")
    op.drop_index("ix_flows_received_at", table_name="flows")
    op.drop_index("ix_invites_user_id", table_name="invites")
    op.drop_table("invites")
