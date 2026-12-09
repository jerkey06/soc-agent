"""Máquina de estados de la investigación (diseño técnico §4).

El estado vive en la base y cada cambio queda en el ledger, así que un caso se puede pausar
y reanudar sin depender del historial del chat. Las transiciones que solo puede decidir una
persona (human-in-the-loop) exigen un analista: el agente no puede cerrar ni escalar un caso.
"""

import logging
import secrets
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.domain.models import DataPolicy, Investigation
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger
from vigil_investigate.observability import log_context
from vigil_investigate.storage.tables import human_action, investigation, investigation_seq

log = logging.getLogger(__name__)

TRANSITIONS: dict[S, set[S]] = {
    S.RECIBIDA: {S.PLANIFICADA},
    S.PLANIFICADA: {S.RECOLECTANDO, S.ESPERANDO_ANALISTA},
    S.RECOLECTANDO: {S.ESPERANDO_ANALISTA, S.ANALIZADA},
    # El analista aporta el dato o la aprobación, o decide analizar con lo que hay.
    S.ESPERANDO_ANALISTA: {S.RECOLECTANDO, S.ANALIZADA},
    S.ANALIZADA: {S.EN_REVISION},
    # Aprobar y cerrar, escalar a L2 o pedir más investigación.
    S.EN_REVISION: {S.CERRADA, S.ESCALADA, S.RECOLECTANDO},
    S.CERRADA: set(),
    S.ESCALADA: set(),
}

ANALYST_ONLY: set[S] = {S.ESPERANDO_ANALISTA, S.EN_REVISION}  # salir de estos estados


class TransitionError(ValueError):
    pass


def check_transition(current: S, target: S, analyst: str | None) -> None:
    if target not in TRANSITIONS[current]:
        raise TransitionError(f"No se puede pasar de {current} a {target}")
    if current in ANALYST_ONLY and not analyst:
        raise TransitionError(f"Salir de {current} requiere un analista")


def _load(conn: Connection, case_id: str, *, lock: bool = False) -> Investigation:
    query = sa.select(investigation).where(investigation.c.id == case_id)
    row = conn.execute(query.with_for_update() if lock else query).first()
    if row is None:
        raise LookupError(f"No existe el caso {case_id}")
    return Investigation.model_validate(row._asdict())


def get(conn: Connection, case_id: str, *, lock: bool = False) -> Investigation:
    return _load(conn, case_id, lock=lock)


def create(
    conn: Connection,
    analyst: str | None = None,
    data_policy: DataPolicy = DataPolicy.LOCAL,
) -> Investigation:
    """Crea un caso INC-00001, INC-00002… en estado RECIBIDA."""
    number = conn.execute(sa.select(investigation_seq.next_value())).scalar_one()
    now = datetime.now(UTC)
    case = Investigation(
        id=f"INC-{number:05d}",
        state=S.RECIBIDA,
        analyst=analyst,
        data_policy=data_policy,
        created_at=now,
        updated_at=now,
    )
    conn.execute(sa.insert(investigation).values(**case.model_dump()))
    ledger.append(
        conn,
        case.id,
        "case_created",
        {"analyst": analyst, "data_policy": data_policy.value},
        created_at=now,
    )
    with log_context(case_id=case.id):
        log.info("caso creado")
    return case


def transition(
    conn: Connection,
    case_id: str,
    target: S,
    *,
    analyst: str | None = None,
    reason: str | None = None,
) -> Investigation:
    """Cambia el estado del caso. analyst=None significa que lo pide el agente."""
    case = _load(conn, case_id, lock=True)
    check_transition(case.state, target, analyst)
    now = datetime.now(UTC)
    conn.execute(
        sa.update(investigation)
        .where(investigation.c.id == case_id)
        .values(state=target, updated_at=now)
    )
    if analyst:
        conn.execute(
            sa.insert(human_action).values(
                id=f"HA-{secrets.token_hex(6)}",
                investigation_id=case_id,
                user=analyst,
                action=f"state:{target.value}"[:64],
                reason=reason,
                created_at=now,
            )
        )
    ledger.append(
        conn,
        case_id,
        "state_changed",
        {
            "from": case.state.value,
            "to": target.value,
            "by": analyst or "agent",
            "reason": reason,
        },
        created_at=now,
    )
    with log_context(case_id=case_id):
        log.info(
            "cambio de estado",
            extra={
                "from_state": case.state.value,
                "to_state": target.value,
                "by": analyst or "agent",
            },
        )
    return case.model_copy(update={"state": target, "updated_at": now})


def resume(conn: Connection, case_id: str) -> tuple[Investigation, str | None]:
    """Estado actual del caso y el motivo del último cambio (p. ej. qué dato se espera)."""
    case = _load(conn, case_id)
    changes = [e for e in ledger.entries(conn, case_id) if e.entry_type == "state_changed"]
    return case, changes[-1].content["reason"] if changes else None
