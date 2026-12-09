"""Ingesta de un original: parser → tabla event → entrada events_ingested en el ledger.

El ledger guarda el digest de los eventos, la versión del parser y sus limitaciones, así que
el informe puede citar qué se analizó, con qué y qué quedó fuera.
"""

import logging
from datetime import tzinfo

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.core.events import store_events
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.observability import log_context
from vigil_investigate.storage.tables import artifact, event
from vigil_investigate.tools.logs import (
    linux_auth,
    powershell,
    structured,
    sysmon,
    web_access,
    windows_security,
)

log = logging.getLogger(__name__)


def _log_factory(name: str):
    return lambda case, art, _year, tz: structured.LogParser(case, art, name, tz)


# nombre → (nombre@versión, fábrica(case_id, artifact_id, year, tz)).
# El año se usa en syslog clásico y la zona cuando la fuente no trae desfase.
PARSERS = {
    linux_auth.NAME: (
        linux_auth.PARSER,
        lambda case, art, year, tz: linux_auth.LinuxAuthParser(
            linux_auth.Options(case, art, year=year, tz=tz)
        ),
    ),
    windows_security.NAME: (
        windows_security.PARSER,
        lambda case, art, year, tz: windows_security.WindowsSecurityParser(
            windows_security.Options(case, art)
        ),
    ),
    sysmon.NAME: (
        sysmon.PARSER,
        lambda case, art, year, tz: sysmon.SysmonParser(windows_security.Options(case, art)),
    ),
    powershell.NAME: (
        powershell.PARSER,
        lambda case, art, year, tz: powershell.PowerShellParser(
            windows_security.Options(case, art)
        ),
    ),
    **{
        name: (f"{name}@1", _log_factory(name))
        for name in (web_access.NAME, structured.APP_JSON, structured.APP_CSV, structured.WAZUH)
    },
}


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
    if parser_name not in PARSERS:
        raise ValueError(f"Parser desconocido: {parser_name}. Disponibles: {', '.join(PARSERS)}")
    versioned, make = PARSERS[parser_name]
    row = conn.execute(
        sa.select(artifact.c.sha256).where(
            artifact.c.id == artifact_id, artifact.c.investigation_id == case_id
        )
    ).first()
    if row is None:
        raise LookupError(f"El artefacto {artifact_id} no pertenece al caso {case_id}")
    done = conn.execute(
        sa.select(sa.literal(1))
        .where(event.c.artifact_id == artifact_id, event.c.parser == versioned)
        .limit(1)
    ).first()
    if done is not None:
        raise ValueError(f"{artifact_id} ya se ingirió con {versioned}")

    parser = make(case_id, artifact_id, year, tz)
    with store.open(row.sha256) as f:
        count, digest = store_events(conn, parser.parse(f))
    stats = parser.stats
    content = {
        "artifact_id": artifact_id,
        "parser": versioned,
        "count": count,
        "events_sha256": digest,
        "records": stats.records,
        "unrecognized": stats.unrecognized,
        "formats": sorted(stats.formats),
        "limitations": stats.limitations(artifact_id),
    }
    ledger.append(conn, case_id, "events_ingested", content)
    with log_context(case_id=case_id):
        log.info("eventos ingeridos", extra={"artifact_id": artifact_id, "count": count})
    return content
