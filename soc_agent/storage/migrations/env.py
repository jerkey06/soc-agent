"""Entorno de Alembic. La URL sale de SOC_DATABASE_URL; nunca se guarda en archivos del repo."""

import os

from alembic import context
from sqlalchemy import create_engine, pool

from soc_agent.storage.tables import metadata

url = os.environ.get("SOC_DATABASE_URL")
if not url:
    raise SystemExit("Define SOC_DATABASE_URL, p. ej. postgresql+psycopg://usuario:clave@host/db")

if context.is_offline_mode():
    context.configure(url=url, target_metadata=metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    with create_engine(url, poolclass=pool.NullPool).connect() as connection:
        context.configure(connection=connection, target_metadata=metadata)
        with context.begin_transaction():
            context.run_migrations()
