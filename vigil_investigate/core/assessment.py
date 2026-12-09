"""Reglas deterministas para la evaluación y persistencia de un caso."""

from dataclasses import dataclass

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.core import states
from vigil_investigate.core.playbook_runner import PlaybookResult
from vigil_investigate.domain.assessment import (
    AssessmentFacts,
    AssessmentResult,
    Impact,
    References,
)
from vigil_investigate.domain.models import Classification as C
from vigil_investigate.domain.models import Confidence, Investigation, LedgerEntry, Severity
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.citations import read_citations
from vigil_investigate.storage.tables import investigation

_RULES_VERSION = 1
_UNKNOWN_TELEMETRY = "Falta una comprobación vigente de la telemetría requerida"
# Columnas en orden de criticidad baja, media, alta y crítica.
_CRITICALITIES = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
_SEVERITY = {
    Impact.NONE: (Severity.LOW, Severity.LOW, Severity.LOW, Severity.LOW),
    Impact.LIMITED: (Severity.LOW, Severity.MEDIUM, Severity.MEDIUM, Severity.HIGH),
    Impact.MATERIAL: (Severity.MEDIUM, Severity.HIGH, Severity.HIGH, Severity.CRITICAL),
    Impact.SEVERE: (Severity.HIGH, Severity.HIGH, Severity.CRITICAL, Severity.CRITICAL),
}
_CONFIDENCE = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)


@dataclass(frozen=True)
class Telemetry:
    seq: int | None = None
    blocked: bool = True
    cap: Confidence | None = Confidence.LOW
    limitations: tuple[str, ...] = (_UNKNOWN_TELEMETRY,)


def _latest_telemetry(entries: list[LedgerEntry], case: Investigation) -> Telemetry:
    for entry in reversed(entries):
        content = entry.content
        if entry.entry_type == "state_changed" and content.get("to") in (
            S.RECOLECTANDO,
            S.ESPERANDO_ANALISTA,
        ):
            # Una reanudación invalida la cobertura de la corrida anterior.
            break
        if entry.entry_type != "playbook_finished":
            continue
        if (
            content.get("playbook_id") != case.playbook_id
            or content.get("playbook_version") != case.playbook_version
        ):
            continue
        if "telemetry_gaps" not in content:
            break
        run = PlaybookResult.model_validate(content)
        blocked = (
            run.state == S.ESPERANDO_ANALISTA
            or bool(run.missing_data)
            or any(gap.kind != "partial_result" for gap in run.telemetry_gaps)
        )
        return Telemetry(
            seq=entry.seq,
            blocked=blocked,
            cap=run.confidence_cap,
            limitations=tuple(gap.message for gap in run.telemetry_gaps),
        )
    return Telemetry()


def _classify(
    facts: AssessmentFacts, telemetry: Telemetry
) -> tuple[C, str, str, tuple[References, ...]]:
    observed, refuted = facts.activity_observed, facts.activity_refuted
    authorized, unauthorized = facts.authorized, facts.unauthorized
    if (authorized and unauthorized) or (refuted and (observed or authorized or unauthorized)):
        return C.INCONCLUSIVE, "contradictory", "Hay hechos confirmados incompatibles", ()
    if telemetry.blocked:
        return C.INCONCLUSIVE, "telemetry_gap", "La telemetría requerida es insuficiente", ()
    if observed and unauthorized:
        return (
            C.TRUE_POSITIVE,
            "unauthorized_activity",
            "Actividad observada y no autorizada",
            (observed, unauthorized),
        )
    if observed and authorized:
        return (
            C.BENIGN_TRUE_POSITIVE,
            "authorized_activity",
            "Actividad observada y autorizada",
            (observed, authorized),
        )
    if refuted:
        return (
            C.FALSE_POSITIVE,
            "activity_refuted",
            "La evidencia refuta la actividad alertada",
            (refuted,),
        )
    return C.INCONCLUSIVE, "insufficient_evidence", "Falta evidencia para resolver la alerta", ()


def _sources(content: dict) -> set[tuple[str, str]]:
    events = content.get("events")
    if not isinstance(events, list):
        return set()
    origins = set()
    for event in events:
        if not isinstance(event, dict):
            continue
        parser, host = event.get("parser"), event.get("host")
        if isinstance(parser, str) and parser and isinstance(host, str) and host.strip():
            origins.add((parser.partition("@")[0].casefold(), host.strip().casefold()))
    return origins


def evaluate(
    facts: AssessmentFacts, telemetry: Telemetry, cited: dict[str, dict]
) -> AssessmentResult:
    """Calcula el resultado usando hechos confirmados y referencias del mismo caso."""
    label, rule, reason, supports = _classify(facts, telemetry)
    limitations = list(telemetry.limitations)
    confidence = Confidence.LOW
    if supports:
        corroborated = all(
            len(set().union(*(_sources(cited[item]) for item in refs))) >= 2 for refs in supports
        )
        confidence = Confidence.HIGH if corroborated else Confidence.MEDIUM
    if telemetry.cap is not None and _CONFIDENCE.index(confidence) > _CONFIDENCE.index(
        telemetry.cap
    ):
        confidence = telemetry.cap

    severity = None
    if facts.asset_criticality is None:
        limitations.append("Severidad sin determinar: falta la criticidad del activo")
    if facts.observed_impact is None:
        limitations.append("Severidad sin determinar: falta evidencia del impacto observado")
    if facts.asset_criticality is not None and facts.observed_impact is not None:
        severity = _SEVERITY[facts.observed_impact.level][
            _CRITICALITIES.index(facts.asset_criticality)
        ]

    return AssessmentResult(
        classification=label,
        confidence=confidence,
        severity=severity,
        rule=rule,
        reason=reason,
        limitations=limitations,
        evidence_ids=facts.references(),
        telemetry_ledger_seq=telemetry.seq,
    )


def assess_case(
    conn: Connection, case_id: str, facts: AssessmentFacts, *, analyst: str | None = None
) -> AssessmentResult:
    """Registra la evaluación y presenta el caso como analizado."""
    with conn.begin_nested():
        case = states.get(conn, case_id, lock=True)
        states.check_transition(case.state, S.ANALIZADA, analyst)
        ids = facts.references()
        cited, invalid = read_citations(conn, case_id, ids)
        if unavailable := (set(ids) - cited.keys()) | invalid:
            raise ValueError(
                f"Evidencias no disponibles o inválidas en el caso: {', '.join(sorted(unavailable))}"
            )

        telemetry = _latest_telemetry(ledger.entries(conn, case_id), case)
        result = evaluate(facts, telemetry, cited)
        conn.execute(
            sa.update(investigation)
            .where(investigation.c.id == case_id)
            .values(
                classification=result.classification,
                confidence=result.confidence,
                severity=result.severity,
            )
        )
        ledger.append(
            conn,
            case_id,
            "case_assessment",
            {
                "rules_version": _RULES_VERSION,
                "analyst": analyst,
                "facts": facts.model_dump(mode="json"),
                **result.model_dump(mode="json"),
            },
        )
        states.transition(conn, case_id, S.ANALIZADA, analyst=analyst, reason=result.reason)
        return result
