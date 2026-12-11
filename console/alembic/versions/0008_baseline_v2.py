"""Device baseline v2 ("M2"): algorithm marker + seen-services set

``algo`` records the baseline method of ``model``. Existing rows hold IsolationForest
pipelines and get ``algo = 'iforest'``; the worker retrains every row whose algo is not the
current one (``m2``: arcsinh -> StandardScaler -> Mahalanobis/Ledoit-Wolf) on its next cycle.
``services`` is the JSON list of ``[protocol, min(src_port, dst_port)]`` pairs seen in the
training window (Tier 3 flags a flow of a never-seen service).

Revision ID: 0008_baseline_v2
Revises: 0007_alert_occurrences
Create Date: 2026-12-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_baseline_v2"
down_revision: str | None = "0007_alert_occurrences"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "device_baselines",
        sa.Column("algo", sa.String(16), nullable=False, server_default=sa.text("'iforest'")),
    )
    op.add_column("device_baselines", sa.Column("services", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("device_baselines") as batch:
        batch.drop_column("services")
        batch.drop_column("algo")
