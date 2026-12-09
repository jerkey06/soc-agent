"""Versión final del informe al aprobar el caso (H5-06).

Inmutable: soc_app solo tiene SELECT e INSERT. Su SHA-256 queda en el ledger (report_final),
cuya entrada se firma con Ed25519.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-09
"""

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "final_report",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("investigation_id", sa.String(length=32), nullable=False),
        sa.Column("language", sa.String(length=8), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigation.id"],
            name=op.f("fk_final_report_investigation_id_investigation"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_final_report")),
        sa.UniqueConstraint(
            "investigation_id", "language", name=op.f("uq_final_report_investigation_id")
        ),
    )
    op.create_index(op.f("ix_final_report_investigation_id"), "final_report", ["investigation_id"])
    op.execute("GRANT SELECT, INSERT ON final_report TO soc_app")


def downgrade() -> None:
    op.drop_table("final_report")
