"""Introduce el rol canónico de la aplicación VIGIL.

Revision ID: 0012
Revises: 0011
"""

from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

_EDITABLE = (
    "investigation, alert, artifact, tool_run, evidence, human_action, asset, technique_mapping"
)
_APPEND_ONLY = (
    "ledger_entry, event, intel_result, attack_catalog, attack_tactic, attack_technique, "
    "attack_log_source, final_report"
)


def upgrade() -> None:
    op.execute("""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vigil_app') THEN
                CREATE ROLE vigil_app NOLOGIN;
            END IF;
        END $$;
    """)
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {_EDITABLE} TO vigil_app")
    op.execute(f"GRANT SELECT, INSERT ON {_APPEND_ONLY} TO vigil_app")
    op.execute("GRANT USAGE ON SEQUENCE investigation_seq TO vigil_app")


def downgrade() -> None:
    # Los roles son del clúster: solo se deshacen permisos de esta base.
    op.execute(f"REVOKE SELECT, INSERT, UPDATE ON {_EDITABLE} FROM vigil_app")
    op.execute(f"REVOKE SELECT, INSERT ON {_APPEND_ONLY} FROM vigil_app")
    op.execute("REVOKE USAGE ON SEQUENCE investigation_seq FROM vigil_app")
