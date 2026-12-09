"""Ejecuta playbooks defensivos mediante el registro y la máquina de estados."""

from typing import Any, Literal

import sqlalchemy as sa
from pydantic import BaseModel, Field, JsonValue
from sqlalchemy.engine import Connection

from vigil_investigate.core import states
from vigil_investigate.core.tools import ToolRunner
from vigil_investigate.domain.models import Confidence, ToolStatus
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger
from vigil_investigate.playbooks.conditions import MISSING, lookup
from vigil_investigate.playbooks.schema import (
    LOCAL_TOOLS,
    FactRef,
    Playbook,
    Step,
    StepRef,
    StepSelection,
)
from vigil_investigate.storage.tables import investigation
from vigil_investigate.tools.contract import ToolResult

_INCOMPLETE = {ToolStatus.ERROR, ToolStatus.UNAVAILABLE}


class TelemetryGap(BaseModel):
    kind: Literal["missing_input", "missing_records", "step_unavailable", "partial_result"]
    message: str
    fields: list[str] = Field(default_factory=list)
    step_id: str | None = None
    tool_run_id: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)


class PlaybookResult(BaseModel):
    state: S
    missing_data: list[str]
    escalation_reasons: list[str]
    telemetry_gaps: list[TelemetryGap] = Field(default_factory=list)
    confidence_cap: Confidence | None = None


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


def _missing_value(value: object) -> bool:
    return value is MISSING or value is None or (isinstance(value, str) and not value.strip())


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
            if _missing_value(value):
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

    missing = [path for path in playbook.required_data if _missing_value(lookup(facts, path))]
    gaps = []
    pause_reason = None
    if missing:
        pause_reason = "Faltan datos requeridos por el playbook"
        gaps.append(TelemetryGap(kind="missing_input", message=pause_reason, fields=missing))
    else:
        if case.state != S.RECOLECTANDO:
            states.transition(conn, case_id, S.RECOLECTANDO)
        for step in steps:
            gap, pause_reason = _run_step(conn, case_id, step, facts, context, runner)
            if gap is not None:
                gaps.append(gap)
            if pause_reason:
                break

    escalation = [
        condition.expression for condition in playbook.escalate_if if condition.matches(context)
    ]
    current = states.get(conn, case_id).state
    if pause_reason and current != S.ESPERANDO_ANALISTA:
        current = states.transition(conn, case_id, S.ESPERANDO_ANALISTA, reason=pause_reason).state
    confidence_cap = Confidence.LOW if gaps else None
    for gap in gaps:
        ledger.append(
            conn,
            case_id,
            "telemetry_gap",
            identity | gap.model_dump(mode="json") | {"confidence_cap": Confidence.LOW.value},
        )
    result = PlaybookResult(
        state=current,
        missing_data=list(dict.fromkeys(path for gap in gaps for path in gap.fields)),
        escalation_reasons=escalation,
        telemetry_gaps=gaps,
        confidence_cap=confidence_cap,
    )
    ledger.append(conn, case_id, "playbook_finished", identity | result.model_dump(mode="json"))
    return result


def _run_step(
    conn: Connection,
    case_id: str,
    step: Step,
    facts: dict,
    context: dict,
    runner: ToolRunner,
) -> tuple[TelemetryGap | None, str | None]:
    audit = {"step_id": step.id, "tool": step.tool}
    if step.when is not None and not step.when.matches(context):
        ledger.append(conn, case_id, "playbook_step", audit | {"status": "skipped"})
        return None, None

    args, missing = _resolve_args(step, facts, context)
    if missing:
        ledger.append(
            conn, case_id, "playbook_step", audit | {"status": "missing_data", "fields": missing}
        )
        if not step.required:
            return None, None
        reason = f"Faltan datos para el paso requerido {step.id}"
        return TelemetryGap(
            kind="missing_input", message=reason, fields=missing, step_id=step.id
        ), reason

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
    gap = _result_gap(step, run)
    if run.status not in _INCOMPLETE:
        context[step.id] = run.summary
    if states.get(conn, case_id).state == S.ESPERANDO_ANALISTA:
        return gap, "La herramienta pausó la investigación"
    if gap is not None and gap.kind != "partial_result":
        return gap, gap.message
    return gap, None


def _result_gap(step: Step, run: ToolResult) -> TelemetryGap | None:
    if not step.required:
        return None
    if run.status in _INCOMPLETE:
        kind = "step_unavailable"
        message = f"El paso requerido {step.id} no pudo completarse"
    elif run.status == ToolStatus.NO_RESULTS and step.requires_records:
        kind = "missing_records"
        message = f"El paso {step.id} no encontró registros de la fuente requerida en el alcance consultado"
    elif run.status == ToolStatus.PARTIAL:
        kind = "partial_result"
        message = f"El paso requerido {step.id} devolvió resultados parciales"
    else:
        return None
    if run.limitations:
        message += ". " + ". ".join(run.limitations[:3])
    return TelemetryGap(
        kind=kind,
        message=message,
        step_id=step.id,
        tool_run_id=run.tool_run_id,
        evidence_ids=run.evidence_ids,
    )
