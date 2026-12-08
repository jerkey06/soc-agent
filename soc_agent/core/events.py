"""Guardado de eventos normalizados (H2-01).

store_events inserta por lotes y devuelve un digest del conjunto: quien ingiere un original
(los parsers de H2-02 y H2-03) lo deja en el ledger, así que cambiar un evento después se
detecta igual que cambiar una evidencia.
"""

import hashlib
from collections.abc import Iterable

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from soc_agent.domain.events import Event, event_json
from soc_agent.evidence import ledger
from soc_agent.storage.tables import artifact, event

BATCH = 1000


def _check_origin(conn: Connection, pairs: set[tuple[str, str]]) -> None:
    """Cada artifact_id debe pertenecer al caso del evento: la FK sola no lo garantiza."""
    artifact_ids = {a for _, a in pairs}
    owners = dict(
        conn.execute(
            sa.select(artifact.c.id, artifact.c.investigation_id).where(
                artifact.c.id.in_(artifact_ids)
            )
        ).all()
    )
    for case_id, artifact_id in sorted(pairs):
        if owners.get(artifact_id) != case_id:
            raise LookupError(f"El artefacto {artifact_id} no pertenece al caso {case_id}")


def _flush(conn: Connection, batch: list[Event]) -> None:
    _check_origin(conn, {(e.investigation_id, e.artifact_id) for e in batch})
    conn.execute(sa.insert(event), [e.model_dump(exclude={"id"}) for e in batch])


def store_events(conn: Connection, events: Iterable[Event]) -> tuple[int, str]:
    """Inserta los eventos y devuelve (cantidad, SHA-256 de sus JSON canónicos en orden)."""
    digest = hashlib.sha256()
    count = 0
    batch: list[Event] = []
    for e in events:
        digest.update(ledger.canonical_json(event_json(e)) + b"\n")
        batch.append(e)
        count += 1
        if len(batch) == BATCH:
            _flush(conn, batch)
            batch = []
    if batch:
        _flush(conn, batch)
    return count, digest.hexdigest()
