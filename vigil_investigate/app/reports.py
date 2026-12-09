"""Ensambla y exporta un borrador del informe a partir de datos del caso."""

import secrets
from datetime import UTC, datetime
from pathlib import Path

import sqlalchemy as sa
from pydantic import AwareDatetime, TypeAdapter, ValidationError
from sqlalchemy.engine import Connection

from vigil_investigate.app.timeline import case_timeline
from vigil_investigate.core import attack, states
from vigil_investigate.core.playbook_runner import PlaybookResult
from vigil_investigate.domain.assessment import AssessmentFacts, AssessmentResult
from vigil_investigate.domain.findings import FindingResult
from vigil_investigate.domain.intel import IntelVerdict
from vigil_investigate.domain.models import (
    Alert,
    Artifact,
    Evidence,
    LedgerEntry,
    ToolRun,
    ToolStatus,
)
from vigil_investigate.domain.models import InvestigationState as State
from vigil_investigate.evidence import ledger
from vigil_investigate.reporting.docx import render_docx
from vigil_investigate.reporting.models import (
    AffectedAsset,
    AttackMapping,
    Conclusion,
    Confidentiality,
    DocumentInformation,
    EscalationNotes,
    ExecutiveSummary,
    ImpactAssessment,
    IncidentClassification,
    IncidentDetails,
    IncidentReport,
    InvestigationFinding,
    Recommendation,
    ReportEvidence,
    ReportLanguage,
    ReportWarning,
)
from vigil_investigate.reporting.pdf import render_pdf
from vigil_investigate.reporting.validation import validate_report
from vigil_investigate.storage.tables import alert, artifact, evidence, final_report, tool_run
from vigil_investigate.tools.intel.lookup import LookupOut
from vigil_investigate.tools.logs.query import QueryPage

_ASSESSED = {State.ANALIZADA, State.EN_REVISION, State.CERRADA, State.ESCALADA}
_AWARE_DATETIME = TypeAdapter(AwareDatetime)
_MESSAGES = {
    "es": {
        "pending": "La clasificación está pendiente de evaluación.",
        "assessed": "La clasificación registrada y sus evidencias están disponibles para revisión.",
        "no_alert": "El caso carece de una alerta registrada.",
        "no_assets": "El caso carece de un inventario confirmado de activos afectados.",
        "timezone": "Hay eventos cuya zona horaria se supuso UTC.",
        "truncated": "La línea de tiempo muestra una página. Usa el cursor para consultar la continuación.",
        "unsupported": "Afirmaciones excluidas por falta de respaldo ({count}).",
        "collect": "Solicitar la telemetría requerida antes de cerrar el caso.",
        "escalation": "Revisar las condiciones de escalamiento con el analista.",
        "encrypted_capture": "El contenido cifrado de la captura no se inspeccionó.",
        "intel_unverified": (
            "Fuente externa no disponible: {provider} no pudo verificar {ioc}. Su reputación "
            "queda sin verificar y no influye en la conclusión."
        ),
        "email_auth": "SPF, DKIM y DMARC se presentan como declaraciones del correo sin verificar.",
        "tool_gap": "Consulta con resultados parciales o sin resultado utilizable ({run}).",
        "tool_rejected": "Consulta rechazada. Motivo registrado en la entrada del ledger {seq}.",
    },
    "en": {
        "pending": "Classification is pending assessment.",
        "assessed": "The recorded classification and its evidence are available for review.",
        "no_alert": "The case has no recorded alert.",
        "no_assets": "The case has no confirmed inventory of affected assets.",
        "timezone": "Some events use an assumed UTC time zone.",
        "truncated": "The timeline shows one page. Use the cursor to retrieve the remaining events.",
        "unsupported": "Claims excluded for lack of support ({count}).",
        "collect": "Request the required telemetry before closing the case.",
        "escalation": "Review the escalation conditions with the analyst.",
        "encrypted_capture": "The encrypted contents of the capture were not inspected.",
        "intel_unverified": (
            "External source unavailable: {provider} could not verify {ioc}. Its reputation "
            "remains unverified and does not affect the conclusion."
        ),
        "email_auth": "SPF, DKIM and DMARC are presented as unverified email declarations.",
        "tool_gap": "Query with partial or unusable results ({run}).",
        "tool_rejected": "Query rejected. The reason is recorded in ledger entry {seq}.",
    },
}


def _last(entries: list[LedgerEntry], kind: str) -> LedgerEntry | None:
    return next((entry for entry in reversed(entries) if entry.entry_type == kind), None)


def _current_run(entries: list[LedgerEntry]) -> list[LedgerEntry]:
    start = next(
        (
            index
            for index, entry in reversed(list(enumerate(entries)))
            if entry.entry_type == "state_changed" and entry.content.get("to") == State.RECOLECTANDO
        ),
        -1,
    )
    return entries[start + 1 :]


def _findings(entries: list[LedgerEntry]) -> tuple[list[InvestigationFinding], int]:
    findings = []
    unsupported = 0
    for entry in entries:
        if entry.entry_type != "finding_validation":
            continue
        result = FindingResult.model_validate(entry.content)
        claim = result.attempts[-1].claim
        if result.status == "validated" and claim is not None:
            findings.append(InvestigationFinding(ledger_seq=entry.seq, **claim.model_dump()))
        else:
            unsupported += 1
    return findings, unsupported


def _text(data: dict, field: str) -> str | None:
    item = data.get(field)
    return item if isinstance(item, str) and item.strip() else None


def _timestamp(data: dict, field: str) -> datetime | None:
    item = _text(data, field)
    if item is None:
        return None
    try:
        return _AWARE_DATETIME.validate_python(item)
    except ValidationError:
        return None


def _alert(conn: Connection, case_id: str) -> Alert | None:
    row = (
        conn.execute(
            sa.select(alert)
            .where(alert.c.investigation_id == case_id)
            .order_by(alert.c.received_at, alert.c.id)
            .limit(1)
        )
        .mappings()
        .first()
    )
    return Alert.model_validate(row) if row is not None else None


def _evidence(conn: Connection, case_id: str) -> ReportEvidence:
    artifacts = conn.execute(
        sa.select(artifact)
        .where(artifact.c.investigation_id == case_id)
        .order_by(artifact.c.added_at, artifact.c.id)
    ).mappings()
    queries = conn.execute(
        sa.select(tool_run)
        .where(tool_run.c.investigation_id == case_id)
        .order_by(tool_run.c.started_at, tool_run.c.id)
    ).mappings()
    results = conn.execute(
        sa.select(evidence)
        .where(evidence.c.investigation_id == case_id)
        .order_by(evidence.c.created_at, evidence.c.id)
    ).mappings()
    return ReportEvidence(
        artifacts=[Artifact.model_validate(row) for row in artifacts],
        queries=[ToolRun.model_validate(row) for row in queries],
        results=[Evidence.model_validate(row) for row in results],
    )


def build_incident_report(
    conn: Connection,
    case_id: str,
    *,
    language: ReportLanguage = "es",
    confidentiality: Confidentiality = "internal",
    timeline_limit: int = 100,
) -> IncidentReport:
    """Lee el caso dentro de la transacción del llamador y construye un borrador."""
    case = states.get(conn, case_id, lock=True)
    messages = _MESSAGES[language]
    first_alert = _alert(conn, case_id)
    payload = first_alert.payload if first_alert is not None else {}
    timeline = case_timeline(conn, case_id, limit=timeline_limit)
    entries = ledger.entries(conn, case_id)
    report_evidence = _evidence(conn, case_id)
    current = _current_run(entries)
    findings, unsupported = _findings(current)

    decision = _last(current, "case_assessment") if case.state in _ASSESSED else None
    assessment = AssessmentResult.model_validate(decision.content) if decision else None
    facts = (
        AssessmentFacts.model_validate(decision.content["facts"]) if decision else AssessmentFacts()
    )
    outcome = assessment.classification if assessment else None
    playbook_entry = _last(current, "playbook_finished")
    playbook = PlaybookResult.model_validate(playbook_entry.content) if playbook_entry else None
    escalation = playbook.escalation_reasons if playbook else []
    gaps = [gap.message for gap in playbook.telemetry_gaps] if playbook else []
    summary = messages["assessed"] if assessment else messages["pending"]

    limitations = [
        message
        for entry in entries
        if entry.entry_type == "events_ingested"
        for message in entry.content.get("limitations", [])
    ]
    limitations.extend(gaps)
    kinds = {item.kind for item in report_evidence.results}
    if "pcap.analyze.output" in kinds:
        limitations.append(messages["encrypted_capture"])
    # PRD §5.11: una fuente externa caída se declara, no se calla.
    limitations.extend(
        messages["intel_unverified"].format(provider=verdict.provider, ioc=result.ioc_value)
        for item in report_evidence.results
        if item.kind == "intel.lookup.output"
        for result in LookupOut.model_validate(item.content).results
        for verdict in result.providers
        if verdict.verdict is IntelVerdict.UNVERIFIED
    )
    if "email.analyze.output" in kinds:
        limitations.append(messages["email_auth"])
    limitations.extend(
        messages["tool_gap"].format(run=run.id)
        for run in report_evidence.queries
        if run.status in {None, ToolStatus.PARTIAL, ToolStatus.ERROR, ToolStatus.UNAVAILABLE}
    )
    limitations.extend(
        messages["tool_rejected"].format(seq=entry.seq)
        for entry in current
        if entry.entry_type == "tool_rejected"
    )
    if assessment:
        limitations.extend(assessment.limitations)
    else:
        limitations.append(summary)
    if first_alert is None:
        limitations.append(messages["no_alert"])
    context = _last(entries, "asset_context")
    affected = (
        [
            AffectedAsset(
                identifier=context.content["asset"]["hostname"],
                criticality=context.content["asset"]["criticality"],
            )
        ]
        if context
        else []
    )
    if not affected:
        limitations.append(messages["no_assets"])
    if timeline.next_cursor is not None:
        limitations.append(messages["truncated"])
    if any(item.tz_source == "assumed" for item in timeline.events):
        limitations.append(messages["timezone"])
    if unsupported:
        limitations.append(messages["unsupported"].format(count=unsupported))

    recommendations = []
    if gaps:
        recommendations.append(Recommendation(action=messages["collect"]))
    if escalation:
        recommendations.append(Recommendation(action=messages["escalation"]))
    transition = _last(entries, "state_changed")
    analyst_note = (
        _text(transition.content, "reason") if transition and case.state == State.ESCALADA else None
    )
    return IncidentReport(
        language=language,
        document_information=DocumentInformation(
            incident_id=case_id,
            report_id=f"RPT-{secrets.token_hex(8)}",
            generated_at=datetime.now(UTC),
            confidentiality=confidentiality,
            incident_state=case.state,
            responsible_analyst=case.analyst,
        ),
        executive_summary=ExecutiveSummary(
            what_happened=next((f.claim for f in findings if f.kind == "observed"), None),
            what_was_detected=first_alert.rule if first_alert else None,
            affected_assets=[a.identifier for a in affected],
            potential_impact=None,
            investigation_status=case.state,
        ),
        incident_classification=IncidentClassification(
            category=_text(payload, "alert_category"),
            severity=assessment.severity if assessment else None,
            priority=None,
            state=case.state,
            classification=outcome,
            confidence=assessment.confidence if assessment else None,
            rule=assessment.rule if assessment else None,
            decision_ledger_seq=decision.seq if decision else None,
        ),
        incident_details=IncidentDetails(
            detected_at=_timestamp(payload, "detected_at"),
            estimated_start_at=_timestamp(payload, "estimated_start_at"),
            alert_received_at=first_alert.received_at if first_alert else None,
            detection_source=first_alert.source if first_alert else None,
            system=_text(payload, "target_host"),
            affected_user=_text(payload, "target_account"),
        ),
        affected_assets=affected,
        indicators_of_compromise=[],
        mitre_attack_mapping=[
            AttackMapping(
                technique_id=m.technique_id,
                tactic=m.tactic_id,
                justification=m.justification,
                evidence_ids=m.evidence_ids,
                attack_version=m.attack_version,
                status=m.status.value,
            )
            for m in attack.mappings(conn, case_id)
        ],
        investigation_timeline=QueryPage(events=timeline.events, next_cursor=timeline.next_cursor),
        investigation_findings=findings,
        evidence=report_evidence,
        impact_assessment=ImpactAssessment(confirmed=facts.observed_impact, potential=None),
        recommendations=recommendations,
        escalation_notes=EscalationNotes(
            recommended=bool(escalation), reasons=escalation, analyst_note=analyst_note
        ),
        investigation_limitations=list(dict.fromkeys(limitations)),
        conclusion=Conclusion(classification=outcome, summary=summary),
    )


def validate_incident_report(
    conn: Connection, case_id: str, report: IncidentReport
) -> list[ReportWarning]:
    """Contrasta un borrador editado contra una lectura nueva del caso."""
    reference = build_incident_report(
        conn,
        case_id,
        language=report.language,
        confidentiality=report.document_information.confidentiality,
        timeline_limit=max(1, min(100, len(report.investigation_timeline.events))),
    )
    return validate_report(report, reference)


LANGUAGES: tuple[ReportLanguage, ...] = ("es", "en")


def final_version(conn: Connection, case_id: str, language: ReportLanguage) -> str | None:
    """El JSON aprobado y firmado del caso (H5-06), si ya se aprobó."""
    return conn.execute(
        sa.select(final_report.c.content).where(
            final_report.c.investigation_id == case_id, final_report.c.language == language
        )
    ).scalar_one_or_none()


def _exportable_report(
    conn: Connection,
    case_id: str,
    language: ReportLanguage,
    confidentiality: Confidentiality,
    timeline_limit: int,
) -> IncidentReport:
    # Un caso aprobado se exporta siempre desde su versión final, no se reconstruye.
    if (final := final_version(conn, case_id, language)) is not None:
        return IncidentReport.model_validate_json(final)
    report = build_incident_report(
        conn,
        case_id,
        language=language,
        confidentiality=confidentiality,
        timeline_limit=timeline_limit,
    )
    report.warnings = validate_report(report, report)
    return report


def export_incident_report_json(
    conn: Connection,
    case_id: str,
    *,
    language: ReportLanguage = "es",
    confidentiality: Confidentiality = "internal",
    timeline_limit: int = 100,
) -> str:
    if (final := final_version(conn, case_id, language)) is not None:
        return final
    return _exportable_report(conn, case_id, language, confidentiality, timeline_limit).to_json()


def export_incident_report_pdf(
    conn: Connection,
    case_id: str,
    *,
    language: ReportLanguage = "es",
    confidentiality: Confidentiality = "internal",
    timeline_limit: int = 100,
) -> bytes:
    return render_pdf(_exportable_report(conn, case_id, language, confidentiality, timeline_limit))


def export_incident_report_docx(
    conn: Connection,
    case_id: str,
    *,
    language: ReportLanguage = "es",
    confidentiality: Confidentiality = "internal",
    timeline_limit: int = 100,
    template: Path | None = None,
) -> bytes:
    report = _exportable_report(conn, case_id, language, confidentiality, timeline_limit)
    return render_docx(report, template)
