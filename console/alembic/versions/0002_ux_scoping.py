"""UX scoping: alerts.kind, agents.ips, device-scoped rules (rules.agent_id)

Revision ID: 0002_ux_scoping
Revises: 0001_initial
Create Date: 2026-12-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_ux_scoping"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

RULES_AGENT_FK = "fk_rules_agent_id_agents"


def upgrade() -> None:
    op.add_column("alerts", sa.Column("kind", sa.String(32), nullable=True))
    op.add_column("agents", sa.Column("ips", sa.JSON(), nullable=True))
    # batch mode: SQLite cannot ALTER TABLE ADD CONSTRAINT (copy-and-move); Postgres is a
    # plain ALTER TABLE.
    with op.batch_alter_table("rules") as batch:
        batch.add_column(sa.Column("agent_id", sa.Uuid(), nullable=True))
        batch.create_foreign_key(RULES_AGENT_FK, "agents", ["agent_id"], ["id"], ondelete="CASCADE")
        batch.create_index("ix_rules_agent_id", ["agent_id"])


def downgrade() -> None:
    with op.batch_alter_table("rules") as batch:
        batch.drop_index("ix_rules_agent_id")
        batch.drop_constraint(RULES_AGENT_FK, type_="foreignkey")
        batch.drop_column("agent_id")
    op.drop_column("agents", "ips")
    op.drop_column("alerts", "kind")
