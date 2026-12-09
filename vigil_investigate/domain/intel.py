"""Inteligencia de amenazas: veredicto de un proveedor sobre un IOC (diseño técnico §5.4)."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

IocKind = Literal["ip", "domain", "url", "hash", "email"]


class IntelVerdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"  # el proveedor conoce el IOC y no lo marca
    UNKNOWN = "unknown"  # el proveedor no tiene datos
    UNVERIFIED = "unverified"  # error, cuota agotada o proveedor no disponible


class ProviderVerdict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: str = Field(max_length=64)
    ioc_kind: IocKind
    ioc_value: str
    verdict: IntelVerdict
    detections: int | None = Field(default=None, ge=0)  # motores o fuentes que lo marcan
    total: int | None = Field(default=None, ge=0)
    reference: str | None = None  # página pública del proveedor sobre el IOC
    error: str | None = None
    requested_at: AwareDatetime
    cached: bool = False
    raw: dict[str, Any] = {}  # respuesta del proveedor tal como llegó

    @field_validator("requested_at")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


class IntelStatus(StrEnum):
    """Estado agregado de un IOC entre proveedores (diseño técnico §5.4)."""

    CORROBORATED = "corroborated"  # dos fuentes positivas, o una más evidencia local
    SUSPICIOUS = "suspicious"  # una sola fuente positiva
    NO_DETECTIONS = "no_detections"  # los proveedores lo conocen y no lo marcan
    UNKNOWN = "unknown"  # ningún proveedor tiene datos
    UNVERIFIED = "unverified"  # ningún proveedor pudo responder


POSITIVE = frozenset({IntelVerdict.MALICIOUS, IntelVerdict.SUSPICIOUS})


class AggregateVerdict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    ioc_kind: IocKind
    ioc_value: str
    status: IntelStatus
    positives: tuple[str, ...]  # proveedores que lo marcan
    local_evidence: bool
    providers: tuple[ProviderVerdict, ...]  # uno por proveedor, para mostrar cada veredicto
    discrepancies: tuple[str, ...]
    limitations: tuple[str, ...]


def _describe(v: ProviderVerdict) -> str:
    if v.detections is None:
        return f"{v.provider}: {v.verdict.value}"
    of = f"/{v.total}" if v.total else ""
    return f"{v.provider}: {v.verdict.value} ({v.detections}{of})"


def aggregate(verdicts: list[ProviderVerdict], local_evidence: bool = False) -> AggregateVerdict:
    """Combina los veredictos de un mismo IOC. Un proveedor cuenta una vez (el más reciente).

    Un IOC no es malicioso solo por aparecer en una fuente aislada (PRD): una fuente positiva
    corrobora únicamente si hay evidencia local que la respalde.
    """
    if not verdicts:
        raise ValueError("no hay veredictos que agregar")
    kind, value = verdicts[0].ioc_kind, verdicts[0].ioc_value
    if any((v.ioc_kind, v.ioc_value) != (kind, value) for v in verdicts):
        raise ValueError("los veredictos no son del mismo IOC")
    latest: dict[str, ProviderVerdict] = {}
    for v in sorted(verdicts, key=lambda v: v.requested_at):
        latest[v.provider] = v
    providers = tuple(latest[name] for name in sorted(latest))

    positives = tuple(v.provider for v in providers if v.verdict in POSITIVE)
    clean = [v for v in providers if v.verdict is IntelVerdict.CLEAN]
    answered = [v for v in providers if v.verdict is not IntelVerdict.UNVERIFIED]
    if len(positives) >= 2 or (positives and local_evidence):
        status = IntelStatus.CORROBORATED
    elif positives:
        status = IntelStatus.SUSPICIOUS
    elif clean:
        status = IntelStatus.NO_DETECTIONS
    elif answered:
        status = IntelStatus.UNKNOWN
    else:
        status = IntelStatus.UNVERIFIED

    discrepancies = ()
    if positives and clean:
        discrepancies = (
            "Los proveedores no coinciden: " + "; ".join(_describe(v) for v in providers),
        )
    limitations = tuple(
        f"{v.provider} no pudo verificar {value}: {v.error or 'sin motivo'}"
        for v in providers
        if v.verdict is IntelVerdict.UNVERIFIED
    )
    return AggregateVerdict(
        ioc_kind=kind,
        ioc_value=value,
        status=status,
        positives=positives,
        local_evidence=local_evidence,
        providers=providers,
        discrepancies=discrepancies,
        limitations=limitations,
    )
