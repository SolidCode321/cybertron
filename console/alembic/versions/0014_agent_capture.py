"""agents.capture: what each agent can see (flow and exec sources)

Revision ID: 0014_agent_capture
Revises: 0013_incidents
Create Date: 2026-12-20
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0014_agent_capture"
down_revision: str | None = "0013_incidents"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("capture", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "capture")
