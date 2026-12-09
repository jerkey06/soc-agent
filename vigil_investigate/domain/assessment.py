"""Hechos estructurados y evaluación resultante de una investigación."""

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from vigil_investigate.domain.findings import EvidenceID
from vigil_investigate.domain.models import Classification, Confidence, Severity

References = Annotated[tuple[EvidenceID, ...], Field(max_length=20)]


class Impact(StrEnum):
    NONE = "none"
    LIMITED = "limited"
    MATERIAL = "material"
    SEVERE = "severe"


class ObservedImpact(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    level: Impact
    evidence_ids: Annotated[References, Field(min_length=1)]


class AssessmentFacts(BaseModel):
    """Hechos confirmados por la aplicación o el analista, con sus citas."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    activity_observed: References = ()
    activity_refuted: References = ()
    authorized: References = ()
    unauthorized: References = ()
    observed_impact: ObservedImpact | None = None
    asset_criticality: Severity | None = None

    def references(self) -> tuple[str, ...]:
        impact_refs = self.observed_impact.evidence_ids if self.observed_impact else ()
        return tuple(
            dict.fromkeys(
                self.activity_observed
                + self.activity_refuted
                + self.authorized
                + self.unauthorized
                + impact_refs
            )
        )


class AssessmentResult(BaseModel):
    classification: Classification
    confidence: Confidence
    severity: Severity | None
    rule: str
    reason: str
    limitations: list[str]
    evidence_ids: tuple[EvidenceID, ...]
    telemetry_ledger_seq: int | None
