"""增加告警调度记录，保留既有诊断与告警。"""

import sqlalchemy as sa

from alembic import op

revision = "0002_alert_dispatches"
down_revision = "0001_initial"


def upgrade() -> None:
    op.create_index("ix_runs_alert_created", "diagnostic_runs", ["alert_id", "created_at"])
    op.create_table(
        "alert_dispatches",
        sa.Column(
            "run_id",
            sa.String(36),
            sa.ForeignKey("diagnostic_runs.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("alert_meta", sa.JSON(), nullable=False),
        sa.Column("delivery_count", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("experts", sa.JSON(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("alert_dispatches")
    op.drop_index("ix_runs_alert_created", table_name="diagnostic_runs")
