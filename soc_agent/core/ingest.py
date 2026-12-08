"""Ingesta de un original: parser → tabla event → entrada events_ingested en el ledger.

El ledger guarda el digest de los eventos, la versión del parser y sus limitaciones, así que
el informe puede citar qué se analizó, con qué y qué quedó fuera.
"""

import logging
from datetime import tzinfo

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from soc_agent.core.events import store_events
from soc_agent.evidence import ledger
from soc_agent.evidence.store import ArtifactStore
from soc_agent.observability import log_context
from soc_agent.storage.tables import artifact, event
from soc_agent.tools.logs import linux_auth

log = logging.getLogger(__name__)
PARSERS = {linux_auth.NAME: linux_auth}


def ingest(
    conn: Connection,
    store: ArtifactStore,
    case_id: str,
    artifact_id: str,
    parser_name: str,
    year: int | None = None,
    tz: tzinfo | None = None,
) -> dict:
    """Normaliza el artefacto con el parser y devuelve el contenido de la entrada del ledger."""
    module = PARSERS.get(parser_name)
    if module is None:
        raise ValueError(f"Parser desconocido: {parser_name}. Disponibles: {', '.join(PARSERS)}")
    row = conn.execute(
        sa.select(artifact.c.sha256).where(
            artifact.c.id == artifact_id, artifact.c.investigation_id == case_id
        )
    ).first()
    if row is None:
        raise LookupError(f"El artefacto {artifact_id} no pertenece al caso {case_id}")
    done = conn.execute(
        sa.select(sa.literal(1))
        .where(event.c.artifact_id == artifact_id, event.c.parser == module.PARSER)
        .limit(1)
    ).first()
    if done is not None:
        raise ValueError(f"{artifact_id} ya se ingirió con {module.PARSER}")

    parser = module.LinuxAuthParser(module.Options(case_id, artifact_id, year=year, tz=tz))
    with store.open(row.sha256) as f:
        count, digest = store_events(conn, parser.parse(f))
    stats = parser.stats
    content = {
        "artifact_id": artifact_id,
        "parser": module.PARSER,
        "count": count,
        "events_sha256": digest,
        "lines": stats.lines,
        "unrecognized": stats.unrecognized,
        "formats": sorted(stats.formats),
        "limitations": stats.limitations(artifact_id),
    }
    ledger.append(conn, case_id, "events_ingested", content)
    with log_context(case_id=case_id):
        log.info("eventos ingeridos", extra={"artifact_id": artifact_id, "count": count})
    return content
