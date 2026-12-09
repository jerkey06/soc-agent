"""Modelo JSON versionado de las quince secciones del informe del PRD."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from vigil_investigate.domain.assessment import ObservedImpact
from vigil_investigate.domain.findings import Claim, EvidenceID
from vigil_investigate.domain.models import (
    Artifact,
    Classification,
    Confidence,
    Evidence,
    Severity,
    ToolRun,
)
from vigil_investigate.domain.models import InvestigationState as State
from vigil_investigate.tools.logs.query import QueryPage

ReportLanguage = Literal["es", "en"]
Confidentiality = Literal["public", "internal", "confidential", "restricted"]


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DocumentInformation(_Section):
    incident_id: str
    report_id: str
    generated_at: AwareDatetime
    confidentiality: Confidentiality
    incident_state: State
    responsible_analyst: str | None
    report_status: Literal["draft"] = "draft"


class ExecutiveSummary(_Section):
    what_happened: str | None
    what_was_detected: str | None
    affected_assets: list[str]
    potential_impact: str | None
    investigation_status: State


class IncidentClassification(_Section):
    category: str | None
    severity: Severity | None
    priority: str | None
    state: State
    classification: Classification | None
    confidence: Confidence | None
    rule: str | None = None
    decision_ledger_seq: int | None = None


class IncidentDetails(_Section):
    detected_at: AwareDatetime | None
    estimated_start_at: AwareDatetime | None
    alert_received_at: AwareDatetime | None
    detection_source: str | None
    system: str | None
    affected_user: str | None


class AffectedAsset(_Section):
    identifier: str
    criticality: Severity | None = None


class Indicator(_Section):
    kind: Literal["ip", "domain", "url", "hash", "email", "other"]
    value: str
    source: str | None = None
    context: str | None = None
    evidence_ids: tuple[EvidenceID, ...] = ()


class AttackMapping(_Section):
    technique_id: str
    tactic: str | None = None
    justification: str
    evidence_ids: tuple[EvidenceID, ...] = ()
    attack_version: str | None = None
    status: str | None = None  # proposed, supported o confirmed (core.attack)


class InvestigationFinding(Claim):
    ledger_seq: int


class ReportEvidence(_Section):
    artifacts: list[Artifact]
    queries: list[ToolRun]
    results: list[Evidence]


class ImpactAssessment(_Section):
    confirmed: ObservedImpact | None
    potential: str | None


class Recommendation(_Section):
    action: str
    priority: str | None = None


class EscalationNotes(_Section):
    recommended: bool
    reasons: list[str]
    analyst_note: str | None


class Conclusion(_Section):
    classification: Classification | None
    summary: str


class ReportWarning(_Section):
    code: str
    path: str
    detail: str


class IncidentReport(_Section):
    schema_version: Literal[1] = 1
    language: ReportLanguage
    document_information: DocumentInformation
    executive_summary: ExecutiveSummary
    incident_classification: IncidentClassification
    incident_details: IncidentDetails
    affected_assets: list[AffectedAsset]
    indicators_of_compromise: list[Indicator]
    mitre_attack_mapping: list[AttackMapping]
    investigation_timeline: QueryPage
    investigation_findings: list[InvestigationFinding]
    evidence: ReportEvidence
    impact_assessment: ImpactAssessment
    recommendations: list[Recommendation]
    escalation_notes: EscalationNotes
    investigation_limitations: list[str]
    conclusion: Conclusion
    warnings: list[ReportWarning] = Field(default_factory=list)

    def to_json(self) -> str:
        return self.model_dump_json(indent=2) + "\n"
