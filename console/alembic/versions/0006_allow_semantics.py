"""Allow rules suppress alerts instead of skipping detection (CT3-01)

Adds ``flows.allowed_by_rule``: True when a user/global allow rule matched the flow. The
flow's verdict is still the real one from the other tiers; such flows never raise an alert.

Revision ID: 0006_allow_semantics
Revises: 0005_session_revocation
Create Date: 2026-12-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_allow_semantics"
down_revision: str | None = "0005_session_revocation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "flows",
        sa.Column("allowed_by_rule", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    with op.batch_alter_table("flows") as batch:
        batch.drop_column("allowed_by_rule")
