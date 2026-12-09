"""Entorno de Alembic. La URL sale de VIGIL_DATABASE_URL; nunca se guarda en archivos del repo."""

from alembic import context
from sqlalchemy import create_engine, pool

from vigil_investigate.settings import get_env
from vigil_investigate.storage.tables import metadata

url = get_env("VIGIL_DATABASE_URL")
if not url:
    raise SystemExit("Define VIGIL_DATABASE_URL, p. ej. postgresql+psycopg://usuario:clave@host/db")

if context.is_offline_mode():
    context.configure(url=url, target_metadata=metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    with create_engine(url, poolclass=pool.NullPool).connect() as connection:
        context.configure(connection=connection, target_metadata=metadata)
        with context.begin_transaction():
            context.run_migrations()
