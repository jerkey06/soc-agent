"""Evidence Ledger: cadena de hashes por caso (diseño técnico §6, Integridad).

    content_hash = SHA-256(JSON canónico de content)
    entry_hash   = SHA-256(prev_hash ‖ JSON canónico de {investigation_id, seq, entry_type,
                                                          content_hash, created_at})

prev_hash es el entry_hash de la entrada anterior, o vacío en la primera. Las entradas nunca
se modifican: una corrección es una entrada nueva. La base lo impone con el rol vigil_app, que
solo tiene INSERT y SELECT sobre ledger_entry.
"""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.domain.models import LedgerEntry
from vigil_investigate.storage.tables import investigation, ledger_entry


def _reject_floats(value: Any) -> None:
    # La representación de un float puede cambiar al pasar por JSONB y romper el hash.
    if isinstance(value, float):
        raise TypeError("El contenido del ledger no admite floats; usa enteros o texto")
    if isinstance(value, dict):
        for v in value.values():
            _reject_floats(v)
    elif isinstance(value, list):
        for v in value:
            _reject_floats(v)


def canonical_json(value: Any) -> bytes:
    """JSON determinista: claves ordenadas, sin espacios, UTF-8."""
    _reject_floats(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _entry_hash(
    prev_hash: str | None,
    investigation_id: str,
    seq: int,
    entry_type: str,
    content_hash: str,
    created_at: datetime,
) -> str:
    body = {
        "investigation_id": investigation_id,
        "seq": seq,
        "entry_type": entry_type,
        "content_hash": content_hash,
        "created_at": created_at.astimezone(UTC).isoformat(),
    }
    return _sha256((prev_hash or "").encode("ascii") + canonical_json(body))


def make_entry(
    prev: LedgerEntry | None,
    investigation_id: str,
    entry_type: str,
    content: dict[str, Any],
    created_at: datetime,
) -> LedgerEntry:
    """Construye la siguiente entrada de la cadena (sin guardarla)."""
    seq = prev.seq + 1 if prev else 1
    prev_hash = prev.entry_hash if prev else None
    content_hash = _sha256(canonical_json(content))
    return LedgerEntry(
        investigation_id=investigation_id,
        seq=seq,
        entry_type=entry_type,
        content=content,
        content_hash=content_hash,
        prev_hash=prev_hash,
        entry_hash=_entry_hash(
            prev_hash, investigation_id, seq, entry_type, content_hash, created_at
        ),
        created_at=created_at,
    )


def verify_chain(entries: list[LedgerEntry]) -> list[str]:
    """Recalcula la cadena completa de un caso. Devuelve los problemas; vacía si está íntegra."""
    problems = []
    prev = None
    for i, e in enumerate(entries, start=1):
        where = f"entrada {e.seq}"
        if e.seq != i:
            problems.append(f"{where}: se esperaba la secuencia {i} (falta o sobra una entrada)")
        if e.prev_hash != (prev.entry_hash if prev else None):
            problems.append(f"{where}: prev_hash no coincide con la entrada anterior")
        if _sha256(canonical_json(e.content)) != e.content_hash:
            problems.append(f"{where}: el contenido no coincide con content_hash")
        expected = _entry_hash(
            e.prev_hash, e.investigation_id, e.seq, e.entry_type, e.content_hash, e.created_at
        )
        if expected != e.entry_hash:
            problems.append(f"{where}: entry_hash no coincide con sus campos")
        prev = e
    return problems


def append(
    conn: Connection,
    investigation_id: str,
    entry_type: str,
    content: dict[str, Any],
    created_at: datetime | None = None,
) -> LedgerEntry:
    """Añade una entrada al ledger del caso dentro de la transacción de conn.

    Bloquea la fila del caso para que dos escrituras simultáneas no compitan por la misma
    secuencia.
    """
    locked = conn.execute(
        sa.select(investigation.c.id)
        .where(investigation.c.id == investigation_id)
        .with_for_update()
    ).first()
    if locked is None:
        raise LookupError(f"No existe la investigación {investigation_id}")
    last = conn.execute(
        sa.select(ledger_entry)
        .where(ledger_entry.c.investigation_id == investigation_id)
        .order_by(ledger_entry.c.seq.desc())
        .limit(1)
    ).first()
    prev = LedgerEntry.model_validate(last._asdict()) if last else None
    entry = make_entry(prev, investigation_id, entry_type, content, created_at or datetime.now(UTC))
    conn.execute(sa.insert(ledger_entry).values(**entry.model_dump()))
    return entry


def entries(conn: Connection, investigation_id: str) -> list[LedgerEntry]:
    """Todas las entradas del caso, en orden."""
    rows = conn.execute(
        sa.select(ledger_entry)
        .where(ledger_entry.c.investigation_id == investigation_id)
        .order_by(ledger_entry.c.seq)
    )
    return [LedgerEntry.model_validate(r._asdict()) for r in rows]
