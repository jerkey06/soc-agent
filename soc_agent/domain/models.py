"""Modelos de dominio del caso (diseño técnico §6). Inmutables: un cambio es un objeto nuevo."""

from enum import StrEnum
from typing import Annotated, Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class InvestigationState(StrEnum):
    """Estados del diseño técnico §4."""

    RECIBIDA = "RECIBIDA"
    PLANIFICADA = "PLANIFICADA"
    RECOLECTANDO = "RECOLECTANDO"
    ESPERANDO_ANALISTA = "ESPERANDO_ANALISTA"
    ANALIZADA = "ANALIZADA"
    EN_REVISION = "EN_REVISION"
    CERRADA = "CERRADA"
    ESCALADA = "ESCALADA"


class Classification(StrEnum):
    TRUE_POSITIVE = "true_positive"
    BENIGN_TRUE_POSITIVE = "benign_true_positive"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class DataPolicy(StrEnum):
    """Qué proveedores LLM pueden recibir datos del caso (diseño técnico §9)."""

    LOCAL = "local"  # solo modelos que corren en la máquina
    # remoto, pero usuarios, equipos, correos, IP internas y dominios internos con seudónimo
    REMOTE_PSEUDONYMIZED = "remote_pseudonymized"
    REMOTE = "remote"  # remoto completo, autorizado por el analista


class ToolStatus(StrEnum):
    """Estados de ToolResult (diseño técnico §4.1)."""

    OK = "ok"
    PARTIAL = "partial"
    NO_RESULTS = "no_results"
    ERROR = "error"
    UNAVAILABLE = "unavailable"


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Investigation(_Record):
    id: str
    state: InvestigationState = InvestigationState.RECIBIDA
    playbook_id: str | None = None
    playbook_version: int | None = None
    classification: Classification | None = None
    confidence: Confidence | None = None
    severity: Severity | None = None
    analyst: str | None = None
    data_policy: DataPolicy = DataPolicy.LOCAL
    attack_version: str | None = None
    created_at: AwareDatetime
    updated_at: AwareDatetime


class Alert(_Record):
    id: str
    investigation_id: str
    source: str
    rule: str | None = None
    payload: dict[str, Any]  # alerta original, sin modificar
    received_at: AwareDatetime


class Artifact(_Record):
    """Archivo del caso. El contenido vive en el almacén por SHA-256 (H1-05)."""

    id: str
    investigation_id: str
    sha256: Sha256
    name: str
    size_bytes: int = Field(ge=0)
    media_type: str
    added_at: AwareDatetime


class ToolRun(_Record):
    id: str
    investigation_id: str
    tool_name: str
    tool_version: str
    arguments: dict[str, Any]
    status: ToolStatus | None = None  # None mientras se ejecuta
    started_at: AwareDatetime
    finished_at: AwareDatetime | None = None


class Evidence(_Record):
    id: str
    investigation_id: str
    tool_run_id: str
    kind: str
    content: dict[str, Any]
    sha256: Sha256  # del JSON canónico de content
    created_at: AwareDatetime


class LedgerEntry(_Record):
    """Eslabón de la cadena del caso: entry_hash = SHA-256(prev_hash ‖ JSON canónico).

    content es un resumen pequeño del hecho registrado (IDs y hashes, no los datos completos).
    """

    investigation_id: str
    seq: int = Field(ge=1)
    entry_type: str
    content: dict[str, Any]
    content_hash: Sha256
    prev_hash: Sha256 | None  # None solo en la primera entrada del caso
    entry_hash: Sha256
    created_at: AwareDatetime


class HumanAction(_Record):
    id: str
    investigation_id: str
    user: str
    action: str
    reason: str | None = None
    created_at: AwareDatetime
