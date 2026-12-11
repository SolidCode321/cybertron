"""Alert aggregation v2 (DG-2): occurrences + last_seen_at on alerts

A repeat of an already-alerted activity updates that alert (``occurrences`` + 1,
``last_seen_at``) instead of being dropped. Existing rows get ``occurrences = 1`` and
``last_seen_at = created_at``.

Revision ID: 0007_alert_occurrences
Revises: 0006_allow_semantics
Create Date: 2026-12-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_alert_occurrences"
down_revision: str | None = "0006_allow_semantics"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "alerts",
        sa.Column("occurrences", sa.Integer(), nullable=False, server_default=sa.text("1")),
    )
    op.add_column("alerts", sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True))
    op.execute("UPDATE alerts SET last_seen_at = created_at WHERE last_seen_at IS NULL")


def downgrade() -> None:
    with op.batch_alter_table("alerts") as batch:
        batch.drop_column("last_seen_at")
        batch.drop_column("occurrences")
