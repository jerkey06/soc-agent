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
