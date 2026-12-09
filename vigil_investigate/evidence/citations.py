"""Lectura de evidencias citadas con alcance por caso y verificación de contenido."""

import hashlib
from collections.abc import Collection

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.evidence import ledger
from vigil_investigate.storage.tables import evidence


def read_citations(
    conn: Connection, case_id: str, ids: Collection[str]
) -> tuple[dict[str, dict], frozenset[str]]:
    if not ids:
        return {}, frozenset()
    rows = conn.execute(
        sa.select(evidence.c.id, evidence.c.content, evidence.c.sha256).where(
            evidence.c.investigation_id == case_id, evidence.c.id.in_(ids)
        )
    )
    cited, invalid = {}, set()
    for item, content, digest in rows:
        try:
            valid = isinstance(content, dict) and (
                hashlib.sha256(ledger.canonical_json(content)).hexdigest() == digest
            )
        except (TypeError, ValueError):
            valid = False
        if valid:
            cited[item] = content
        else:
            invalid.add(item)
    return cited, frozenset(invalid)
