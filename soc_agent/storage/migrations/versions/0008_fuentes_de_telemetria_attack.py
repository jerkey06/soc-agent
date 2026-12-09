"""Fuentes de registro de las analíticas de ATT&CK por técnica (H3-09).

Parte del catálogo: soc_app solo tiene SELECT e INSERT.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-09
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "attack_log_source",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("version", sa.String(length=16), nullable=False),
        sa.Column("technique_id", sa.String(length=16), nullable=False),
        sa.Column("strategy_id", sa.Text(), nullable=False),
        sa.Column("analytic_id", sa.Text(), nullable=False),
        sa.Column("platform", sa.String(length=64), nullable=True),
        sa.Column("data_component", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("channel", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["version", "technique_id"],
            ["attack_technique.version", "attack_technique.technique_id"],
            name=op.f("fk_attack_log_source_version_attack_technique"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_attack_log_source")),
    )
    op.create_index(
        "ix_attack_log_source_technique", "attack_log_source", ["version", "technique_id"]
    )
    op.execute("GRANT SELECT, INSERT ON attack_log_source TO soc_app")


def downgrade() -> None:
    op.drop_table("attack_log_source")
