"""Secuencia para los números de caso INC-00001… (H1-10).

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-08
"""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE SEQUENCE investigation_seq")
    op.execute("GRANT USAGE ON SEQUENCE investigation_seq TO soc_app")


def downgrade() -> None:
    op.execute("DROP SEQUENCE investigation_seq")
