"""Contrato de afirmaciones y resultado de sus comprobaciones."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

EvidenceID = Annotated[str, StringConstraints(pattern=r"^EV-[a-zA-Z0-9_-]+$", max_length=64)]
Entity = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]


class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    claim: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
    kind: Literal["observed", "inferred", "hypothesis"]
    evidence_ids: Annotated[tuple[EvidenceID, ...], Field(min_length=1, max_length=20)]
    entities: Annotated[tuple[Entity, ...], Field(max_length=32)]

    @field_validator("claim", "entities")
    @classmethod
    def _storable_text(cls, value: str | tuple[str, ...]) -> str | tuple[str, ...]:
        for text in (value,) if isinstance(value, str) else value:
            text.encode("utf-8")
            if "\x00" in text:
                raise ValueError("El texto contiene un carácter nulo")
        return value


class ClaimIssue(BaseModel):
    code: Literal[
        "invalid_claim",
        "missing_evidence",
        "invalid_evidence",
        "missing_entity",
        "missing_value",
        "retry_failed",
    ]
    value: str | None = None


class ClaimAttempt(BaseModel):
    claim: Claim | None
    issues: list[ClaimIssue]


class FindingResult(BaseModel):
    status: Literal["validated", "unsupported"]
    attempts: tuple[ClaimAttempt, ...]
