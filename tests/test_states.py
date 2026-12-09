import re

import pytest
import sqlalchemy as sa

from vigil_investigate.core import states
from vigil_investigate.core.states import TRANSITIONS, TransitionError, check_transition
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger
from vigil_investigate.storage.tables import human_action, investigation

# --- Tabla de transiciones ---


def test_every_state_is_in_the_table():
    assert set(TRANSITIONS) == set(S)


def test_closed_and_escalated_are_final():
    assert TRANSITIONS[S.CERRADA] == TRANSITIONS[S.ESCALADA] == set()


@pytest.mark.parametrize(
    ("current", "target"),
    [(S.RECIBIDA, S.ANALIZADA), (S.RECOLECTANDO, S.CERRADA), (S.CERRADA, S.RECOLECTANDO)],
)
def test_invalid_transitions(current, target):
    with pytest.raises(TransitionError, match="No se puede pasar"):
        check_transition(current, target, analyst="ana")


@pytest.mark.parametrize("target", [S.CERRADA, S.ESCALADA, S.RECOLECTANDO])
def test_agent_cannot_decide_a_review(target):
    with pytest.raises(TransitionError, match="requiere un analista"):
        check_transition(S.EN_REVISION, target, analyst=None)
    check_transition(S.EN_REVISION, target, analyst="ana")


def test_agent_cannot_leave_waiting_for_analyst():
    with pytest.raises(TransitionError, match="requiere un analista"):
        check_transition(S.ESPERANDO_ANALISTA, S.RECOLECTANDO, analyst=None)


def test_agent_drives_the_automatic_steps():
    for current, target in [
        (S.RECIBIDA, S.PLANIFICADA),
        (S.PLANIFICADA, S.RECOLECTANDO),
        (S.RECOLECTANDO, S.ESPERANDO_ANALISTA),
        (S.RECOLECTANDO, S.ANALIZADA),
        (S.ANALIZADA, S.EN_REVISION),
    ]:
        check_transition(current, target, analyst=None)


# --- Con PostgreSQL ---


def _state(conn, case_id):
    return conn.execute(
        sa.select(investigation.c.state).where(investigation.c.id == case_id)
    ).scalar_one()


def test_create_numbers_cases_and_logs_them(conn):
    a, b = states.create(conn, analyst="ana"), states.create(conn)
    assert re.fullmatch(r"INC-\d{5}", a.id) and int(b.id[4:]) == int(a.id[4:]) + 1
    assert a.state is S.RECIBIDA and _state(conn, a.id) == S.RECIBIDA
    assert [e.entry_type for e in ledger.entries(conn, a.id)] == ["case_created"]


def test_full_lifecycle_with_pause_and_resume(conn):
    case = states.create(conn)
    states.transition(conn, case.id, S.PLANIFICADA)
    states.transition(conn, case.id, S.RECOLECTANDO)
    states.transition(
        conn, case.id, S.ESPERANDO_ANALISTA, reason="Falta auth.log del servidor DC01"
    )

    # Pausa: otra sesión retoma el caso solo con lo que hay en la base.
    resumed, reason = states.resume(conn, case.id)
    assert resumed.state is S.ESPERANDO_ANALISTA
    assert reason == "Falta auth.log del servidor DC01"

    states.transition(conn, case.id, S.RECOLECTANDO, analyst="ana", reason="auth.log cargado")
    states.transition(conn, case.id, S.ANALIZADA)
    states.transition(conn, case.id, S.EN_REVISION)
    states.transition(conn, case.id, S.CERRADA, analyst="ana", reason="Falso positivo")

    assert _state(conn, case.id) == S.CERRADA
    entries = ledger.entries(conn, case.id)
    assert ledger.verify_chain(entries) == []
    assert [e.content["to"] for e in entries[1:]] == [
        "PLANIFICADA",
        "RECOLECTANDO",
        "ESPERANDO_ANALISTA",
        "RECOLECTANDO",
        "ANALIZADA",
        "EN_REVISION",
        "CERRADA",
    ]
    actions = conn.execute(
        sa.select(human_action.c.user, human_action.c.action)
        .where(human_action.c.investigation_id == case.id)
        .order_by(human_action.c.created_at)
    ).all()
    assert [tuple(a) for a in actions] == [("ana", "state:RECOLECTANDO"), ("ana", "state:CERRADA")]


def test_rejected_transition_changes_nothing(conn):
    case = states.create(conn)
    with pytest.raises(TransitionError):
        states.transition(conn, case.id, S.CERRADA)
    assert _state(conn, case.id) == S.RECIBIDA
    assert len(ledger.entries(conn, case.id)) == 1


def test_unknown_case(conn):
    with pytest.raises(LookupError):
        states.transition(conn, "INC-99999", S.PLANIFICADA)


def test_app_role_can_run_the_lifecycle(conn):
    conn.execute(sa.text("SET LOCAL ROLE vigil_app"))
    case = states.create(conn)
    states.transition(conn, case.id, S.PLANIFICADA)
    assert _state(conn, case.id) == S.PLANIFICADA
