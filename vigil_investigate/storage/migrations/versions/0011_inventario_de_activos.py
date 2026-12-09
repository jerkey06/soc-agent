"""Inventario de activos importado desde CSV o YAML (H5-07).

Es global, no de un caso: una importación nueva actualiza el activo por su nombre. Cada caso
guarda en su ledger (asset_context) la copia que usó, así que actualizar el inventario no
cambia casos anteriores.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-09
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "asset",
        sa.Column("hostname", sa.String(length=256), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=True),
        sa.Column("os", sa.String(length=256), nullable=True),
        sa.Column("function", sa.String(length=256), nullable=True),
        sa.Column(
            "criticality",
            sa.Enum(
                "critical",
                "high",
                "medium",
                "low",
                name="asset_criticality",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("owner", sa.String(length=256), nullable=True),
        sa.Column("internet_exposed", sa.Boolean(), nullable=False),
        sa.Column("source_sha256", sa.String(length=64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("hostname", name=op.f("pk_asset")),
    )
    op.execute("GRANT SELECT, INSERT, UPDATE ON asset TO soc_app")


def downgrade() -> None:
    op.drop_table("asset")
