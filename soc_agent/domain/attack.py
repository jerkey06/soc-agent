"""Catálogo MITRE ATT&CK versionado y mapeos de técnicas del caso (diseño técnico §5.5)."""

from enum import StrEnum
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, StringConstraints

TechniqueId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]
TacticId = Annotated[str, StringConstraints(pattern=r"^TA\d{4}$")]


class MappingStatus(StrEnum):
    PROPOSED = "proposed"  # propuesta: sin evidencias que la respalden
    SUPPORTED = "supported"  # respaldada por evidencias del caso
    CONFIRMED = "confirmed"  # confirmada por un analista


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Tactic(_Frozen):
    id: TacticId
    shortname: str
    name: str


class Technique(_Frozen):
    id: TechniqueId
    name: str
    tactics: tuple[TacticId, ...]
    is_subtechnique: bool
    deprecated: bool = False
    revoked: bool = False
    url: str | None = None


class Catalog(_Frozen):
    version: str
    name: str
    sha256: str
    tactics: tuple[Tactic, ...]
    techniques: tuple[Technique, ...]


class TechniqueMapping(_Frozen):
    id: str
    investigation_id: str
    attack_version: str
    technique_id: TechniqueId
    tactic_id: TacticId | None
    justification: str
    evidence_ids: tuple[str, ...]
    status: MappingStatus
    proposed_by: str
    confirmed_by: str | None = None
    created_at: AwareDatetime
    updated_at: AwareDatetime
