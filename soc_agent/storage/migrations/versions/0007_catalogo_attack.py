"""Catálogo MITRE ATT&CK versionado y mapeos de técnicas por caso (H3-08).

El catálogo no se corrige (soc_app: SELECT e INSERT). Los mapeos cambian de estado
(propuesto → respaldado → confirmado), así que admiten UPDATE; cada cambio va al ledger.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-09
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "attack_catalog",
        sa.Column("version", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("loaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("version", name=op.f("pk_attack_catalog")),
    )
    op.create_table(
        "attack_tactic",
        sa.Column("version", sa.String(length=16), nullable=False),
        sa.Column("tactic_id", sa.String(length=8), nullable=False),
        sa.Column("shortname", sa.String(length=64), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["version"],
            ["attack_catalog.version"],
            name=op.f("fk_attack_tactic_version_attack_catalog"),
        ),
        sa.PrimaryKeyConstraint("version", "tactic_id", name=op.f("pk_attack_tactic")),
    )
    op.create_table(
        "attack_technique",
        sa.Column("version", sa.String(length=16), nullable=False),
        sa.Column("technique_id", sa.String(length=16), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("tactics", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("is_subtechnique", sa.Boolean(), nullable=False),
        sa.Column("deprecated", sa.Boolean(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("url", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["version"],
            ["attack_catalog.version"],
            name=op.f("fk_attack_technique_version_attack_catalog"),
        ),
        sa.PrimaryKeyConstraint("version", "technique_id", name=op.f("pk_attack_technique")),
    )
    op.add_column("investigation", sa.Column("attack_version", sa.String(length=16), nullable=True))
    op.create_foreign_key(
        op.f("fk_investigation_attack_version_attack_catalog"),
        "investigation",
        "attack_catalog",
        ["attack_version"],
        ["version"],
    )
    op.create_table(
        "technique_mapping",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("investigation_id", sa.String(length=32), nullable=False),
        sa.Column("attack_version", sa.String(length=16), nullable=False),
        sa.Column("technique_id", sa.String(length=16), nullable=False),
        sa.Column("tactic_id", sa.String(length=8), nullable=True),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("evidence_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "proposed",
                "supported",
                "confirmed",
                name="mapping_status",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("proposed_by", sa.String(length=128), nullable=False),
        sa.Column("confirmed_by", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["attack_version", "technique_id"],
            ["attack_technique.version", "attack_technique.technique_id"],
            name=op.f("fk_technique_mapping_attack_version_attack_technique"),
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigation.id"],
            name=op.f("fk_technique_mapping_investigation_id_investigation"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_technique_mapping")),
    )
    op.create_index(
        op.f("ix_technique_mapping_investigation_id"),
        "technique_mapping",
        ["investigation_id"],
    )
    op.execute("GRANT SELECT, INSERT ON attack_catalog, attack_tactic, attack_technique TO soc_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON technique_mapping TO soc_app")


def downgrade() -> None:
    op.drop_table("technique_mapping")
    op.drop_column("investigation", "attack_version")
    op.drop_table("attack_technique")
    op.drop_table("attack_tactic")
    op.drop_table("attack_catalog")
