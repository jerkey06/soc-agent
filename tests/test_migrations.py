import io
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from vigil_investigate.storage.tables import metadata

PYPROJECT = Path(__file__).parents[1] / "pyproject.toml"


def _config(buffer=None) -> Config:
    return Config(toml_file=str(PYPROJECT), output_buffer=buffer)


def test_offline_sql_creates_every_table(monkeypatch):
    monkeypatch.setenv("VIGIL_DATABASE_URL", "postgresql+psycopg://u:p@localhost/db")
    out = io.StringIO()
    command.upgrade(_config(out), "head", sql=True)
    sql = out.getvalue()
    for table in metadata.tables:
        assert f"CREATE TABLE {table} " in sql or f'CREATE TABLE "{table}"' in sql
    assert "CONSTRAINT ck_ledger_entry_prev_hash_only_first" in sql
    assert "CONSTRAINT ck_investigation_investigation_state" in sql


@pytest.mark.skipif(not os.environ.get("VIGIL_DATABASE_URL"), reason="requiere PostgreSQL")
def test_migrations_match_tables_and_round_trip():
    cfg = _config()
    command.upgrade(cfg, "head")
    command.check(cfg)  # falla si tables.py y las migraciones no coinciden
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
