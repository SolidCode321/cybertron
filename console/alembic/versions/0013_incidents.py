"""Automated analyst: incidents, response_actions, entity_feedback, alerts.incident_id

Revision ID: 0013_incidents
Revises: 0012_host_events
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0013_incidents"
down_revision: str | None = "0012_host_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONT = sa.JSON().with_variant(JSONB(), "postgresql")
TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column(
            "user_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("verdict", sa.String(16), nullable=False),
        sa.Column("confidence", sa.Float, nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("summary", sa.String(600), nullable=False),
        sa.Column("attack", JSONT, nullable=False),
        sa.Column("first_seen", TS, nullable=False),
        sa.Column("last_seen", TS, nullable=False),
        sa.Column("agent_ids", JSONT, nullable=False),
        sa.Column("entities", JSONT, nullable=False),
        sa.Column("report", JSONT, nullable=False),
        sa.Column("notified", sa.Boolean, nullable=False),
        sa.Column("pinned", sa.Boolean, nullable=False),
        sa.Column("dirty", sa.Boolean, nullable=False),
        sa.Column("analysed_at", TS, nullable=True),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("updated_at", TS, nullable=True),
    )
    op.create_index("ix_incidents_user_last", "incidents", ["user_id", "last_seen"])
    with op.batch_alter_table("alerts") as b:
        b.add_column(sa.Column("incident_id", sa.Uuid, nullable=True))
        b.create_foreign_key(
            "fk_alerts_incident", "incidents", ["incident_id"], ["id"], ondelete="SET NULL"
        )
    op.create_index("ix_alerts_incident_id", "alerts", ["incident_id"])
    op.create_table(
        "response_actions",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column(
            "user_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "agent_id", sa.Uuid, sa.ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "incident_id",
            sa.Uuid,
            sa.ForeignKey("incidents.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("params", JSONT, nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column(
            "requested_by", sa.Uuid, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("sent_at", TS, nullable=True),
        sa.Column("done_at", TS, nullable=True),
        sa.Column("result", JSONT, nullable=True),
    )
    op.create_index("ix_response_actions_user_id", "response_actions", ["user_id"])
    op.create_index("ix_response_actions_agent_status", "response_actions", ["agent_id", "status"])
    op.create_table(
        "entity_feedback",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column(
            "user_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("entity", sa.String(600), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.UniqueConstraint("user_id", "entity", name="uq_entity_feedback"),
    )


def downgrade() -> None:
    op.drop_table("entity_feedback")
    op.drop_index("ix_response_actions_agent_status", table_name="response_actions")
    op.drop_index("ix_response_actions_user_id", table_name="response_actions")
    op.drop_table("response_actions")
    op.drop_index("ix_alerts_incident_id", table_name="alerts")
    with op.batch_alter_table("alerts") as b:
        b.drop_constraint("fk_alerts_incident", type_="foreignkey")
        b.drop_column("incident_id")
    op.drop_index("ix_incidents_user_last", table_name="incidents")
    op.drop_table("incidents")
