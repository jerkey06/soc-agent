"""Configuración desde el entorno y transacciones contra la base, para la CLI y la API."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from soc_agent.evidence.store import ArtifactStore


def required_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Falta la variable de entorno {name}")
    return value


class Workspace:
    """La base de datos (usuario de soc_app) y el almacén de originales."""

    def __init__(self, database_url: str, artifact_dir: Path) -> None:
        self.engine = sa.create_engine(database_url)
        self.store = ArtifactStore(artifact_dir)

    @classmethod
    def from_env(cls) -> "Workspace":
        """SOC_DATABASE_URL y SOC_ARTIFACT_DIR."""
        return cls(required_env("SOC_DATABASE_URL"), Path(required_env("SOC_ARTIFACT_DIR")))

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        """Se confirma al salir sin error; cualquier excepción la deshace entera."""
        try:
            with self.engine.begin() as conn:
                yield conn
        except sa.exc.OperationalError as e:
            detail = str(e.orig).splitlines()[0] if e.orig else type(e).__name__
            raise RuntimeError(f"No se pudo conectar a la base de datos: {detail}") from None

    def close(self) -> None:
        self.engine.dispose()
