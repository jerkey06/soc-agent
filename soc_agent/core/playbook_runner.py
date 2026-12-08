"""Ejecuta playbooks defensivos mediante el registro y la máquina de estados."""

from typing import Any

import sqlalchemy as sa
from pydantic import BaseModel, JsonValue
from sqlalchemy.engine import Connection

from soc_agent.core import states
from soc_agent.core.tools import ToolRunner
from soc_agent.domain.models import InvestigationState as S
from soc_agent.domain.models import ToolStatus
from soc_agent.evidence import ledger
from soc_agent.playbooks.conditions import MISSING, lookup
from soc_agent.playbooks.schema import LOCAL_TOOLS, FactRef, Playbook, Step, StepRef, StepSelection
from soc_agent.storage.tables import investigation

_INCOMPLETE = {ToolStatus.ERROR, ToolStatus.UNAVAILABLE}


class PlaybookResult(BaseModel):
    state: S
    missing_data: list[str]
    escalation_reasons: list[str]


def _planned_steps(
    playbook: Playbook, runner: ToolRunner, selection: StepSelection | None
) -> list[Step]:
    selected = () if selection is None else selection.step_ids
    allowed = {step.id for step in playbook.steps if step.model_selectable}
    if len(set(selected)) != len(selected) or set(selected) - allowed:
        raise ValueError("La selección contiene pasos duplicados o no permitidos")
    steps = [step for step in playbook.steps if not step.model_selectable or step.id in selected]
    for step in steps:
        registered = runner.registry.get(step.tool)
        if (
            step.tool not in LOCAL_TOOLS
            or registered is None
            or registered[0].permission != "read"
            or "read" not in runner.allowed
            or registered[0].sends_data_externally
        ):
            raise ValueError(f"Herramienta local de lectura no disponible: {step.tool}")
    return steps


def _resolve_args(step: Step, facts: dict, context: dict) -> tuple[dict[str, Any], list[str]]:
    args = {}
    missing = []
    for name, value in step.args.items():
        if isinstance(value, FactRef | StepRef):
            source, path = (
                (facts, value.from_fact)
                if isinstance(value, FactRef)
                else (context, value.from_step)
            )
            value = lookup(source, path)
            if value is MISSING or value is None:
                missing.append(path)
                continue
        args[name] = value
    return args, missing


def run_playbook(
    conn: Connection,
    case_id: str,
    playbook: Playbook,
    facts: dict[str, JsonValue],
    runner: ToolRunner,
    selection: StepSelection | None = None,
) -> PlaybookResult:
    """Usa hechos aportados por la aplicación y una selección opcional de IDs."""
    steps = _planned_steps(playbook, runner, selection)
    for path, expected in playbook.activation.items():
        actual = lookup(facts, path)
        if type(actual) is not type(expected) or actual != expected:
            raise ValueError(f"El playbook {playbook.id} no aplica a este caso")

    with conn.begin_nested():
        return _run(conn, case_id, playbook, facts, runner, steps)


def _run(
    conn: Connection,
    case_id: str,
    playbook: Playbook,
    facts: dict,
    runner: ToolRunner,
    steps: list[Step],
) -> PlaybookResult:
    case = states.get(conn, case_id, lock=True)
    identity = {"playbook_id": playbook.id, "playbook_version": playbook.version}
    if case.state == S.RECIBIDA:
        states.transition(conn, case_id, S.PLANIFICADA)
        conn.execute(
            sa.update(investigation).where(investigation.c.id == case_id).values(**identity)
        )
    elif (
        case.state not in (S.PLANIFICADA, S.RECOLECTANDO)
        or case.playbook_id != playbook.id
        or case.playbook_version != playbook.version
    ):
        raise states.TransitionError(f"El caso {case_id} no permite ejecutar este playbook")

    ledger.append(
        conn, case_id, "playbook_started", identity | {"steps": [step.id for step in steps]}
    )
    context = {name: value for name, value in facts.items() if name != "facts"}
    for step in playbook.steps:
        context.pop(step.id, None)
    context["facts"] = facts

    missing = [path for path in playbook.required_data if lookup(facts, path) in (MISSING, None)]
    pause_reason = "Faltan datos requeridos por el playbook" if missing else None
    if not missing:
        if case.state != S.RECOLECTANDO:
            states.transition(conn, case_id, S.RECOLECTANDO)
        for step in steps:
            pause_reason, missing = _run_step(conn, case_id, step, facts, context, runner)
            if pause_reason:
                break

    escalation = [
        condition.expression for condition in playbook.escalate_if if condition.matches(context)
    ]
    current = states.get(conn, case_id).state
    if pause_reason and current != S.ESPERANDO_ANALISTA:
        current = states.transition(conn, case_id, S.ESPERANDO_ANALISTA, reason=pause_reason).state
    result = PlaybookResult(state=current, missing_data=missing, escalation_reasons=escalation)
    ledger.append(conn, case_id, "playbook_finished", identity | result.model_dump(mode="json"))
    return result


def _run_step(
    conn: Connection,
    case_id: str,
    step: Step,
    facts: dict,
    context: dict,
    runner: ToolRunner,
) -> tuple[str | None, list[str]]:
    audit = {"step_id": step.id, "tool": step.tool}
    if step.when is not None and not step.when.matches(context):
        ledger.append(conn, case_id, "playbook_step", audit | {"status": "skipped"})
        return None, []

    args, missing = _resolve_args(step, facts, context)
    if missing:
        ledger.append(
            conn, case_id, "playbook_step", audit | {"status": "missing_data", "fields": missing}
        )
        return (f"Faltan datos para {step.id}", missing) if step.required else (None, [])

    run = runner.run(conn, case_id, step.tool, args)
    ledger.append(
        conn,
        case_id,
        "playbook_step",
        audit
        | {
            "status": run.status.value,
            "tool_run_id": run.tool_run_id,
            "evidence_ids": run.evidence_ids,
        },
    )
    if states.get(conn, case_id).state == S.ESPERANDO_ANALISTA:
        return "La herramienta pausó la investigación", []
    if run.status not in _INCOMPLETE:
        context[step.id] = run.summary
    elif step.required:
        return f"El paso requerido {step.id} no pudo completarse", []
    return None, []
