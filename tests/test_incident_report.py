"""Contrato y exportación del borrador de investigación."""

from datetime import UTC, datetime

import pytest
import sqlalchemy as sa

from soc_agent.app.cases import add_artifact, assess_case, execute_playbook, review_claim
from soc_agent.app.reports import build_incident_report, export_incident_report_json
from soc_agent.core import states
from soc_agent.core.ingest import ingest
from soc_agent.domain.assessment import AssessmentFacts, ObservedImpact
from soc_agent.domain.models import InvestigationState as State
from soc_agent.evidence import ledger
from soc_agent.evidence.store import ArtifactStore
from soc_agent.reporting.models import IncidentReport
from soc_agent.storage.tables import alert

CASE = "INC-TEST-1"
NOW = datetime(2026, 12, 8, 12, tzinfo=UTC)
SECTIONS = {
    "document_information",
    "executive_summary",
    "incident_classification",
    "incident_details",
    "affected_assets",
    "indicators_of_compromise",
    "mitre_attack_mapping",
    "investigation_timeline",
    "investigation_findings",
    "evidence",
    "impact_assessment",
    "recommendations",
    "escalation_notes",
    "investigation_limitations",
    "conclusion",
}
PLAYBOOK = """
id: auth-review
version: 1
steps:
  - id: logins
    tool: logs.query
    requires_records: true
escalate_if:
  - logins.count > 1
"""


def test_json_schema_requires_all_fifteen_sections():
    schema = IncidentReport.model_json_schema()
    assert set(schema["required"]) == SECTIONS | {"language"}
    assert schema["properties"]["schema_version"]["const"] == 1
    assert set(schema["properties"]["language"]["enum"]) == {"es", "en"}


def test_empty_case_is_exported_as_a_draft_with_explicit_unknowns(conn):
    report = build_incident_report(conn, CASE)
    reread = IncidentReport.model_validate_json(report.to_json())
    assert reread == report
    assert set(report.model_dump()) == SECTIONS | {"schema_version", "language"}
    assert report.document_information.report_status == "draft"
    assert report.incident_details.detected_at is None
    assert report.incident_classification.classification is None
    assert report.investigation_timeline.events == []
    assert report.indicators_of_compromise == [] and report.affected_assets == []
    assert report.impact_assessment.confirmed is None
    assert "El caso carece de una alerta registrada." in report.investigation_limitations
    assert ledger.entries(conn, CASE) == []


def test_json_from_case_preserves_findings_timeline_and_citations(conn, tmp_path):
    store = ArtifactStore(tmp_path / "store")
    path = tmp_path / "auth.log"
    first_time = "Dec  8 11:59:00"
    path.write_text(
        f"{first_time} srv sshd[1]: Accepted password for ana from 203.0.113.7 port 22 ssh2\n"
        "2026-12-08T12:00:00Z srv sshd[1]: Accepted password for ana from 203.0.113.7 port 22 ssh2\n",
        encoding="utf-8",
    )
    original = add_artifact(conn, store, CASE, path)
    ingest(conn, store, CASE, original.id, "linux_auth", year=2026)
    conn.execute(
        sa.insert(alert).values(
            id="AL-1",
            investigation_id=CASE,
            source="sensor",
            rule="Alerta sintética",
            received_at=NOW,
            payload={
                "alert_category": "authentication_failure",
                "target_host": "srv",
                "target_account": "ana",
                "detected_at": NOW.isoformat(),
            },
        )
    )
    execute_playbook(conn, store, CASE, PLAYBOOK, {})
    citation = next(
        e.content["evidence_ids"][0]
        for e in ledger.entries(conn, CASE)
        if e.entry_type == "playbook_step"
    )
    observation = "Ana inició sesión desde 203.0.113.7."
    proposal = {
        "claim": observation,
        "kind": "observed",
        "evidence_ids": [citation],
        "entities": ["ana", "203.0.113.7"],
    }
    assert review_claim(conn, CASE, proposal).status == "validated"
    assert (
        review_claim(conn, CASE, proposal | {"claim": "Hubo 999 accesos"}).status == "unsupported"
    )
    assess_case(
        conn,
        CASE,
        AssessmentFacts(
            activity_observed=(citation,),
            unauthorized=(citation,),
            asset_criticality="high",
            observed_impact=ObservedImpact(level="limited", evidence_ids=(citation,)),
        ),
    )
    other = states.create(conn)
    add_artifact(conn, store, other.id, path)
    previous = ledger.entries(conn, CASE)

    data = export_incident_report_json(
        conn, CASE, language="en", confidentiality="confidential", timeline_limit=1
    )
    report = IncidentReport.model_validate_json(data)
    assert report.language == "en" and report.schema_version == 1
    assert report.document_information.confidentiality == "confidential"
    assert report.incident_details.detected_at == NOW
    assert report.incident_details.detection_source == "sensor"
    assert report.incident_classification.classification == "true_positive"
    assert report.incident_classification.severity == "medium"
    assert report.incident_classification.decision_ledger_seq is not None
    assert report.executive_summary.what_happened == observation
    assert report.conclusion.classification == "true_positive"
    (finding,) = report.investigation_findings
    assert finding.evidence_ids == (citation,) and finding.kind == "observed"
    (evidence,) = report.evidence.results
    assert evidence.id == citation and evidence.sha256
    assert [a.id for a in report.evidence.artifacts] == [original.id]
    (event,) = report.investigation_timeline.events
    assert event.time_original == first_time and event.artifact_id == original.id
    assert report.investigation_timeline.next_cursor is not None
    assert report.escalation_notes.recommended and report.recommendations
    assert "Claims excluded for lack of support (1)." in report.investigation_limitations
    assert "Some events use an assumed UTC time zone." in report.investigation_limitations
    assert any("cursor" in item for item in report.investigation_limitations)
    assert ledger.entries(conn, CASE) == previous

    states.transition(conn, CASE, State.EN_REVISION)
    states.transition(conn, CASE, State.RECOLECTANDO, analyst="ana")
    reopened = build_incident_report(conn, CASE)
    assert reopened.conclusion.classification is None
    assert reopened.investigation_findings == []


def test_unknown_case_fails_explicitly(conn):
    with pytest.raises(LookupError, match="No existe el caso"):
        export_incident_report_json(conn, "INC-DESCONOCIDO")
