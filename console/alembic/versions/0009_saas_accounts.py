"""SaaS accounts: households, emailed tokens, 2FA, plans, admin, audit log

Existing users are marked verified and grandfathered onto the family plan. ``invites`` gains
``email`` + ``role`` (household invites; NULL role = registration invite).

Revision ID: 0009_saas_accounts
Revises: 0008_baseline_v2
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0009_saas_accounts"
down_revision: str | None = "0008_baseline_v2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)
USER_FK = "users.id"


def upgrade() -> None:
    op.add_column("users", sa.Column("email_verified_at", TS, nullable=True))
    op.add_column("users", sa.Column("display_name", sa.String(80), nullable=True))
    op.add_column("users", sa.Column("totp_secret", sa.String(64), nullable=True))
    op.add_column(
        "users", sa.Column("totp_enabled", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.add_column("users", sa.Column("totp_last_step", sa.Integer(), nullable=True))
    op.add_column("users", sa.Column("totp_recovery", sa.Text(), nullable=True))
    op.add_column(
        "users", sa.Column("is_admin", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.add_column("users", sa.Column("disabled_at", TS, nullable=True))
    op.add_column("users", sa.Column("plan", sa.String(16), nullable=False, server_default="free"))
    # Accounts from before plans are grandfathered onto the top plan, so the upgrade never cuts
    # their history to the free plan's 7 days (retention would delete it on the next run).
    op.execute("UPDATE users SET email_verified_at = created_at, plan = 'family'")

    op.add_column("invites", sa.Column("email", sa.String(320), nullable=True))
    op.add_column("invites", sa.Column("role", sa.String(16), nullable=True))

    op.create_table(
        "household_members",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "owner_id", sa.Uuid(), sa.ForeignKey(USER_FK, ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey(USER_FK, ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("created_at", TS, nullable=False),
    )
    op.create_index("ix_household_members_owner_id", "household_members", ["owner_id"])

    op.create_table(
        "user_tokens",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey(USER_FK, ondelete="CASCADE"), nullable=False),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("new_email", sa.String(320), nullable=True),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("expires_at", TS, nullable=False),
        sa.Column("used_at", TS, nullable=True),
    )
    op.create_index("ix_user_tokens_user_id", "user_tokens", ["user_id"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "owner_id", sa.Uuid(), sa.ForeignKey(USER_FK, ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "actor_id", sa.Uuid(), sa.ForeignKey(USER_FK, ondelete="SET NULL"), nullable=True
        ),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("target", sa.String(320), nullable=True),
        sa.Column("ip", sa.String(64), nullable=True),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("meta", sa.JSON().with_variant(JSONB(), "postgresql"), nullable=True),
    )
    op.create_index("ix_audit_events_owner_created", "audit_events", ["owner_id", "created_at"])
    op.create_index("ix_audit_events_actor_id", "audit_events", ["actor_id"])
    op.create_index("ix_audit_events_created_at", "audit_events", ["created_at"])


def downgrade() -> None:
    op.drop_table("audit_events")
    op.drop_table("user_tokens")
    op.drop_table("household_members")
    with op.batch_alter_table("invites") as batch:
        batch.drop_column("role")
        batch.drop_column("email")
    with op.batch_alter_table("users") as batch:
        for col in (
            "plan",
            "disabled_at",
            "is_admin",
            "totp_recovery",
            "totp_last_step",
            "totp_enabled",
            "totp_secret",
            "display_name",
            "email_verified_at",
        ):
            batch.drop_column(col)
