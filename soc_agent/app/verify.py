"""Caso de uso: verificar la integridad de un caso (soc verify).

Recalcula la cadena del ledger y el hash de cada original del almacén. La firma Ed25519
del reporte aprobado se añade en H5-06.
"""

import os
from pathlib import Path

import sqlalchemy as sa
from pydantic import BaseModel
from sqlalchemy.engine import Connection

from soc_agent.evidence import ledger
from soc_agent.evidence.store import ArtifactStore
from soc_agent.storage.tables import artifact, investigation


class VerifyReport(BaseModel):
    case_id: str
    ledger_entries: int
    artifacts: int
    problems: list[str]

    @property
    def ok(self) -> bool:
        return not self.problems


def verify_case(conn: Connection, store: ArtifactStore, case_id: str) -> VerifyReport:
    exists = conn.execute(sa.select(investigation.c.id).where(investigation.c.id == case_id))
    if exists.first() is None:
        raise LookupError(f"No existe el caso {case_id}")

    chain = ledger.entries(conn, case_id)
    problems = [f"ledger, {p}" for p in ledger.verify_chain(chain)]

    files = conn.execute(
        sa.select(artifact.c.id, artifact.c.name, artifact.c.sha256)
        .where(artifact.c.investigation_id == case_id)
        .order_by(artifact.c.id)
    ).all()
    for f in files:
        try:
            intact = store.verify(f.sha256)
        except FileNotFoundError:
            problems.append(f"artefacto {f.id} ({f.name}): falta el original en el almacén")
            continue
        if not intact:
            problems.append(f"artefacto {f.id} ({f.name}): el original no coincide con su SHA-256")

    return VerifyReport(
        case_id=case_id, ledger_entries=len(chain), artifacts=len(files), problems=problems
    )


def _required_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Falta la variable de entorno {name}")
    return value


def verify(case_id: str) -> VerifyReport:
    """verify_case con la configuración del entorno (SOC_DATABASE_URL, SOC_ARTIFACT_DIR)."""
    engine = sa.create_engine(_required_env("SOC_DATABASE_URL"))
    store = ArtifactStore(Path(_required_env("SOC_ARTIFACT_DIR")))
    try:
        with engine.connect() as conn:
            return verify_case(conn, store, case_id)
    except sa.exc.OperationalError as e:
        detail = str(e.orig).splitlines()[0] if e.orig else type(e).__name__
        raise RuntimeError(f"No se pudo conectar a la base de datos: {detail}") from None
    finally:
        engine.dispose()
