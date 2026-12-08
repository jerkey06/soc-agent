import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from soc_agent.storage.tables import investigation

CASE_ID = "INC-TEST-1"


@pytest.fixture(scope="session")
def engine():
    url = os.environ.get("SOC_DATABASE_URL")
    if not url:
        pytest.skip("requiere PostgreSQL (SOC_DATABASE_URL)")
    command.upgrade(Config(toml_file=str(Path(__file__).parents[1] / "pyproject.toml")), "head")
    eng = sa.create_engine(url)
    yield eng
    eng.dispose()


@pytest.fixture
def conn(engine):
    """Conexión con un caso de prueba; todo se deshace al terminar."""
    with engine.connect() as c:
        tx = c.begin()
        now = datetime.now(UTC)
        c.execute(
            sa.insert(investigation).values(
                id=CASE_ID, state="RECIBIDA", created_at=now, updated_at=now
            )
        )
        yield c
        tx.rollback()
