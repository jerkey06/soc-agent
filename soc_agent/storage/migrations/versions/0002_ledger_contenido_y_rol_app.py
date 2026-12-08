"""Contenido del ledger y rol soc_app con el ledger en solo INSERT/SELECT (H1-06).

La aplicación se conecta con un usuario miembro de soc_app; las migraciones, con el dueño
de las tablas. Cada migración que cree una tabla debe dar sus permisos a soc_app.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

APP_TABLES = "investigation, alert, artifact, tool_run, evidence, human_action"


def upgrade() -> None:
    op.add_column(
        "ledger_entry",
        sa.Column("content", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    )
    op.execute(
        """
        DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'soc_app') THEN
                CREATE ROLE soc_app NOLOGIN;
            END IF;
        END $$;
        """
    )
    # Sin DELETE en ninguna tabla: el MVP no borra datos de casos (decisión Q6).
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {APP_TABLES} TO soc_app")
    op.execute("GRANT SELECT, INSERT ON ledger_entry TO soc_app")


def downgrade() -> None:
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM soc_app")
    # shortcut: el rol es de todo el clúster; si otra base lo usa, este DROP falla. Basta
    # mientras haya una base por clúster (MVP).
    op.execute("DROP ROLE soc_app")
    op.drop_column("ledger_entry", "content")
