"""Evento normalizado: subconjunto de OCSF (diseño técnico §5.1 y D6).

Todos los parsers producen Event, así que logs.query, la línea de tiempo y las reglas
trabajan sobre un solo esquema. Cada evento apunta a su origen (artifact_id + source_ref) y
conserva el registro crudo y la hora tal como venía escrita.
"""

from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime, tzinfo
from enum import IntEnum, StrEnum
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator


class TzSource(StrEnum):
    """De dónde salió la zona horaria de time_utc."""

    EXPLICIT = "explicit"  # el registro trae su desfase (ISO 8601 con zona, EVTX en UTC)
    CONFIGURED = "configured"  # el analista indicó la zona de esa fuente
    ASSUMED = "assumed"  # no se conoce: se supuso UTC y se declara como limitación


class OcsfClass(IntEnum):
    """class_uid de OCSF que usa el MVP."""

    BASE_EVENT = 0
    PROCESS_ACTIVITY = 1007
    SCRIPT_ACTIVITY = 1009
    AUTHENTICATION = 3002
    NETWORK_ACTIVITY = 4001
    HTTP_ACTIVITY = 4002
    DNS_ACTIVITY = 4003


class AuthActivity(IntEnum):
    """activity_id de la clase Authentication."""

    LOGON = 1
    LOGOFF = 2


class OcsfStatus(IntEnum):
    UNKNOWN = 0
    SUCCESS = 1
    FAILURE = 2
    OTHER = 99


# Sin floats: el digest de los eventos usa el JSON canónico del ledger.
AttributeValue = str | int | bool | None


class Event(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: int | None = None  # lo asigna la base
    investigation_id: str
    artifact_id: str
    source_ref: str = Field(max_length=128)  # dentro del original: "line:123", "record:4567"
    time_utc: AwareDatetime
    time_original: str  # tal como venía escrita
    tz_source: TzSource
    class_uid: int  # OcsfClass
    activity_id: int | None = None
    status_id: int | None = None  # OcsfStatus
    host: str | None = None
    user: str | None = None
    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None
    process: str | None = None
    attributes: dict[str, AttributeValue] = {}  # campos propios de la fuente (p. ej. puerto)
    parser: str = Field(max_length=64)  # nombre@versión, p. ej. linux_auth@1
    raw: str

    @field_validator("time_utc")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


def normalize_time(value: datetime, tz: tzinfo | None = None) -> tuple[datetime, TzSource]:
    """Hora en UTC y de dónde salió la zona.

    Con desfase propio se respeta; sin él se usa la zona configurada para la fuente y, si no
    hay, se supone UTC (y el evento queda como supuesto).
    """
    if value.tzinfo is not None and value.utcoffset() is not None:
        return value.astimezone(UTC), TzSource.EXPLICIT
    if tz is not None:
        # shortcut: en el cambio de horario una hora repetida se toma como la primera
        # (fold=0). Basta para logs de autenticación; si importa, la fuente debe traer desfase.
        return value.replace(tzinfo=tz).astimezone(UTC), TzSource.CONFIGURED
    return value.replace(tzinfo=UTC), TzSource.ASSUMED


def timezone_limitations(events: Iterable[Event]) -> list[str]:
    """Una limitación por original con eventos cuya zona horaria se supuso."""
    assumed: Counter[str] = Counter(
        e.artifact_id for e in events if e.tz_source is TzSource.ASSUMED
    )
    return [tz_limitation(artifact, n) for artifact, n in sorted(assumed.items())]


def tz_limitation(artifact_id: str, count: int) -> str:
    return f"La zona horaria de {count} evento(s) de {artifact_id} no se conoce; se supuso UTC"


def event_json(event: Event) -> dict[str, Any]:
    """Forma canónica del evento sin el id de la base (para digests y evidencias)."""
    return event.model_dump(mode="json", exclude={"id"})
