"""Resultados de proveedores de inteligencia: caché y cuenta de cuota (H3-02).

Como el ledger, no se corrigen: soc_app solo tiene SELECT e INSERT.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-09
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "intel_result",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("ioc_kind", sa.String(length=16), nullable=False),
        sa.Column("ioc_value", sa.Text(), nullable=False),
        sa.Column(
            "verdict",
            sa.Enum(
                "malicious",
                "suspicious",
                "clean",
                "unknown",
                "unverified",
                name="intel_verdict",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("detections", sa.Integer(), nullable=True),
        sa.Column("total", sa.Integer(), nullable=True),
        sa.Column("reference", sa.Text(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("raw", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_intel_result")),
    )
    op.create_index(
        "ix_intel_result_lookup",
        "intel_result",
        ["provider", "ioc_kind", "ioc_value", "requested_at"],
    )
    op.create_index("ix_intel_result_quota", "intel_result", ["provider", "requested_at"])
    op.execute("GRANT SELECT, INSERT ON intel_result TO soc_app")


def downgrade() -> None:
    op.drop_table("intel_result")
