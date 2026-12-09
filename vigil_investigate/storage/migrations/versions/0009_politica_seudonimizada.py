"""Política de datos "remote_pseudonymized" (H3-13).

La columna es VARCHAR con CHECK: se rehace la restricción con el valor nuevo. Los casos
existentes no cambian.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-09
"""

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

_DROP = """
DO $$
DECLARE c text;
BEGIN
  FOR c IN SELECT conname FROM pg_constraint
           WHERE conrelid = 'investigation'::regclass AND contype = 'c'
             AND pg_get_constraintdef(oid) LIKE '%data_policy%'
  LOOP
    EXECUTE format('ALTER TABLE investigation DROP CONSTRAINT %I', c);
  END LOOP;
END $$;
"""


def _check(values: tuple[str, ...]) -> None:
    op.execute(_DROP)
    allowed = ", ".join(f"'{v}'" for v in values)
    op.create_check_constraint("data_policy", "investigation", f"data_policy IN ({allowed})")


def upgrade() -> None:
    _check(("local", "remote_pseudonymized", "remote"))


def downgrade() -> None:
    op.execute(
        "UPDATE investigation SET data_policy = 'local' WHERE data_policy = 'remote_pseudonymized'"
    )
    _check(("local", "remote"))
