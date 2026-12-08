"""Política de datos por caso: local o remote (H1-13).

Los casos existentes quedan en local, lo seguro: nada sale a un proveedor remoto sin que el
analista lo autorice. soc_app ya tiene UPDATE sobre investigation.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "investigation",
        sa.Column(
            "data_policy",
            sa.Enum(
                "local",
                "remote",
                name="data_policy",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
            server_default="local",
        ),
    )


def downgrade() -> None:
    op.drop_column("investigation", "data_policy")
