"""Contrato y exportación del borrador de investigación."""

from datetime import UTC, datetime

import pytest
import sqlalchemy as sa

from vigil_investigate.app.cases import add_artifact, assess_case, execute_playbook, review_claim
from vigil_investigate.app.reports import (
    build_incident_report,
    export_incident_report_json,
    validate_incident_report,
)
from vigil_investigate.core import states
from vigil_investigate.core.ingest import ingest
from vigil_investigate.domain.assessment import AssessmentFacts, ObservedImpact
from vigil_investigate.domain.models import InvestigationState as State
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.reporting.models import AttackMapping, IncidentReport, Indicator
from vigil_investigate.reporting.validation import ReportValidationError, validate_report
from vigil_investigate.storage.tables import alert
from vigil_investigate.storage.tables import evidence as evidence_table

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
    reread = IncidentReport.model_validate_json(export_incident_report_json(conn, CASE))
    validate_incident_report(conn, CASE, reread)
    assert IncidentReport.model_validate_json(report.to_json()) == report
    assert set(report.model_dump()) == SECTIONS | {"schema_version", "language", "warnings"}
    assert report.document_information.report_status == "draft"
    assert report.incident_details.detected_at is None
    assert report.incident_classification.classification is None
    assert report.investigation_timeline.events == [] and reread.warnings == []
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
    validate_incident_report(conn, CASE, report)

    advisory = report.model_copy(deep=True)
    advisory.indicators_of_compromise = [
        Indicator(kind="ip", value="203.0.113.7", source=" ", evidence_ids=(citation,)),
    ]
    (warning,) = [
        warning
        for warning in validate_incident_report(conn, CASE, advisory)
        if warning.code.startswith("ioc_")
    ]
    assert warning.code == "ioc_missing_source"
    assert warning.path == "indicators_of_compromise[0].source"
    advisory.indicators_of_compromise[0].source = original.id
    assert not any(
        w.code == "ioc_missing_source" for w in validate_incident_report(conn, CASE, advisory)
    )

    edited = report.model_copy(deep=True)
    edited.document_information.report_id = " "
    edited.incident_details.detected_at = NOW.replace(day=20)
    edited.investigation_findings[0] = finding.model_copy(update={"evidence_ids": ("EV-absent",)})
    edited.indicators_of_compromise = [
        Indicator(kind="ip", value="203.0.113.99", evidence_ids=(citation,)),
    ]
    edited.mitre_attack_mapping = [AttackMapping(technique_id="T1110", justification="Claim")]
    edited.investigation_limitations = []
    edited.conclusion.summary = (
        "999 logins from 203.0.113.99 on 2026-12-20T00:00:00Z at https://invented.example/x."
    )
    with pytest.raises(ReportValidationError) as error:
        validate_incident_report(conn, CASE, edited)
    assert {(item.code, item.path) for item in error.value.issues} >= {
        ("blank_field", "document_information.report_id"),
        ("case_mismatch", "incident_details"),
        ("missing_evidence", "investigation_findings[0]"),
        ("unsupported_ioc", "indicators_of_compromise[0].value"),
        ("missing_attack_catalog", "mitre_attack_mapping"),
        ("missing_limitation", "investigation_limitations"),
    }
    assert {item.detail for item in error.value.issues if item.path == "conclusion.summary"} == {
        "999",
        "203.0.113.99",
        "2026-12-20T00:00:00Z",
        "https://invented.example/x",
    }
    assert ledger.entries(conn, CASE) == previous

    states.transition(conn, CASE, State.EN_REVISION)
    states.transition(conn, CASE, State.RECOLECTANDO, analyst="ana")
    reopened = build_incident_report(conn, CASE)
    assert reopened.conclusion.classification is None
    assert reopened.investigation_findings == []


def test_required_report_section_is_a_blocking_error():
    invalid = IncidentReport.model_construct()
    with pytest.raises(ReportValidationError) as error:
        validate_report(invalid, invalid)
    assert {(item.code, item.path) for item in error.value.issues} >= {
        ("invalid_field", section) for section in SECTIONS
    }


def test_export_blocks_evidence_with_modified_content(conn, tmp_path):
    execute_playbook(conn, ArtifactStore(tmp_path), CASE, PLAYBOOK, {})
    (stored,) = build_incident_report(conn, CASE).evidence.results

    conn.execute(
        sa.update(evidence_table)
        .where(evidence_table.c.id == stored.id)
        .values(content={"count": 999})
    )

    with pytest.raises(ReportValidationError) as error:
        export_incident_report_json(conn, CASE)
    assert [(item.code, item.path) for item in error.value.issues] == [
        ("invalid_evidence", "evidence.results")
    ]


def test_unknown_case_fails_explicitly(conn):
    with pytest.raises(LookupError, match="No existe el caso"):
        export_incident_report_json(conn, "INC-DESCONOCIDO")
