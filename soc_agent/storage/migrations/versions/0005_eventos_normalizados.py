"""Eventos normalizados, subconjunto de OCSF (H2-01).

Los eventos no se corrigen: soc_app solo tiene SELECT e INSERT, como en el ledger.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "event",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("investigation_id", sa.String(length=32), nullable=False),
        sa.Column("artifact_id", sa.String(length=64), nullable=False),
        sa.Column("source_ref", sa.String(length=128), nullable=False),
        sa.Column("time_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("time_original", sa.Text(), nullable=False),
        sa.Column(
            "tz_source",
            sa.Enum(
                "explicit",
                "configured",
                "assumed",
                name="tz_source",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("class_uid", sa.Integer(), nullable=False),
        sa.Column("activity_id", sa.Integer(), nullable=True),
        sa.Column("status_id", sa.Integer(), nullable=True),
        sa.Column("host", sa.Text(), nullable=True),
        sa.Column("user", sa.Text(), nullable=True),
        sa.Column("src_ip", postgresql.INET(), nullable=True),
        sa.Column("dst_ip", postgresql.INET(), nullable=True),
        sa.Column("process", sa.Text(), nullable=True),
        sa.Column("attributes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("parser", sa.String(length=64), nullable=False),
        sa.Column("raw", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["artifact_id"], ["artifact.id"], name=op.f("fk_event_artifact_id_artifact")
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigation.id"],
            name=op.f("fk_event_investigation_id_investigation"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_event")),
        sa.UniqueConstraint("artifact_id", "source_ref", "parser", name="uq_event_origin"),
    )
    op.create_index("ix_event_case_time", "event", ["investigation_id", "time_utc"])
    op.create_index("ix_event_case_user", "event", ["investigation_id", "user"])
    op.create_index("ix_event_case_src_ip", "event", ["investigation_id", "src_ip"])
    op.execute("GRANT SELECT, INSERT ON event TO soc_app")


def downgrade() -> None:
    op.drop_table("event")
