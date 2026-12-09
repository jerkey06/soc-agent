"""Guardado de eventos normalizados (H2-01).

store_events inserta por lotes y devuelve un digest del conjunto: quien ingiere un original
(los parsers de H2-02 y H2-03) lo deja en el ledger, así que cambiar un evento después se
detecta igual que cambiar una evidencia.
"""

import hashlib
from collections.abc import Iterable

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.domain.events import Event, event_json
from vigil_investigate.evidence import ledger
from vigil_investigate.storage.tables import artifact, event
from vigil_investigate.tools.ioc import Ioc
from vigil_investigate.tools.logs.query import HASH_ATTRIBUTES, Cursor, LogMatch, QueryIn, QueryPage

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


def query_events(conn: Connection, case_id: str, args: QueryIn, timeout_s: int) -> QueryPage:
    """Lee una página ordenada de eventos dentro de la transacción del caso."""
    cols = event.c
    stmt = sa.select(*(cols[name] for name in LogMatch.model_fields)).where(
        cols.investigation_id == case_id
    )
    if args.user is not None:
        stmt = stmt.where(cols.user == args.user)
    if args.host is not None:
        stmt = stmt.where(cols.host == args.host)
    if args.ip is not None:
        stmt = stmt.where(sa.or_(cols.src_ip == args.ip, cols.dst_ip == args.ip))
    if args.file_hash is not None:
        attribute = HASH_ATTRIBUTES[len(args.file_hash)]
        stmt = stmt.where(cols.attributes.contains({attribute: args.file_hash}))
    for name in ("src_ip", "class_uid", "activity_id", "status_id"):
        value = getattr(args, name)
        if value is not None:
            stmt = stmt.where(cols[name] == value)
    if args.start_time is not None:
        stmt = stmt.where(cols.time_utc >= args.start_time)
    if args.after_time is not None:
        stmt = stmt.where(cols.time_utc > args.after_time)
    if args.end_time is not None:
        stmt = stmt.where(cols.time_utc < args.end_time)
    if args.cursor is not None:
        stmt = stmt.where(
            sa.tuple_(cols.time_utc, cols.id) > (args.cursor.time_utc, args.cursor.id)
        )
    stmt = stmt.order_by(cols.time_utc, cols.id).limit(args.limit + 1)
    rows = _limited(conn, stmt, timeout_s)
    events = [LogMatch.model_validate(row) for row in rows[: args.limit]]
    next_cursor = None
    if len(rows) > args.limit:
        last = events[-1]
        next_cursor = Cursor(time_utc=last.time_utc, id=last.id)
    return QueryPage(events=events, next_cursor=next_cursor)


def _limited(conn: Connection, stmt: sa.Select, timeout_s: int) -> list:
    """Ejecuta stmt con un statement_timeout local que nunca supera el ya configurado."""
    # El savepoint aísla fallos de consulta y permite restaurar el timeout local.
    with conn.begin_nested() as scoped:
        current_ms = conn.execute(
            sa.text("SELECT setting::integer FROM pg_settings WHERE name = 'statement_timeout'")
        ).scalar_one()
        timeout_ms = min(current_ms, timeout_s * 1000) if current_ms else timeout_s * 1000
        conn.execute(
            sa.text("SELECT set_config('statement_timeout', :ms, true)"),
            {"ms": str(timeout_ms)},
        )
        rows = conn.execute(stmt).mappings().all()
        scoped.rollback()
    return rows


def scan_events(
    conn: Connection,
    case_id: str,
    class_uids: frozenset[int],
    cursor: Cursor | None,
    limit: int,
    timeout_s: int,
) -> tuple[list[Event], Cursor | None]:
    """Eventos completos (con atributos y registro crudo) de esas clases, por hora UTC e ID."""
    cols = event.c
    stmt = sa.select(event).where(
        cols.investigation_id == case_id, cols.class_uid.in_(sorted(class_uids))
    )
    if cursor is not None:
        stmt = stmt.where(sa.tuple_(cols.time_utc, cols.id) > (cursor.time_utc, cursor.id))
    rows = _limited(conn, stmt.order_by(cols.time_utc, cols.id).limit(limit + 1), timeout_s)
    events = [Event.model_validate(dict(row)) for row in rows[:limit]]
    after = None
    if len(rows) > limit:
        after = Cursor(time_utc=events[-1].time_utc, id=events[-1].id)
    return events, after


def seen_in_events(conn: Connection, case_id: str, ioc: Ioc) -> bool:
    """El IOC aparece en los eventos normalizados del caso: evidencia local para intel."""
    cols = event.c
    if ioc.kind == "ip":
        found = sa.or_(cols.src_ip == ioc.value, cols.dst_ip == ioc.value)
    elif ioc.kind == "hash" and len(ioc.value) in HASH_ATTRIBUTES:
        found = cols.attributes.contains({HASH_ATTRIBUTES[len(ioc.value)]: ioc.value})
    else:
        # shortcut: dominios, URL y correos no se buscan aún; sin campo normalizado para ellos.
        return False
    stmt = sa.select(sa.literal(1)).where(cols.investigation_id == case_id, found).limit(1)
    return conn.execute(stmt).first() is not None
