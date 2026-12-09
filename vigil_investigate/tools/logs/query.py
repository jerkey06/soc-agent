"""Contrato y presentación de logs.query (H2-04)."""

import json
from datetime import UTC, datetime
from typing import Annotated

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
    model_validator,
)

from vigil_investigate.domain.events import TzSource
from vigil_investigate.tools.contract import ToolContext, ToolOutput, ToolSpec

# Longitud del hash en hexadecimal → atributo donde lo guarda el parser (Sysmon: Hashes).
HASH_ATTRIBUTES = {32: "md5", 40: "sha1", 64: "sha256"}


class Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    time_utc: AwareDatetime
    id: Annotated[int, Field(strict=True, ge=1, le=2**63 - 1)]


class QueryIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user: str | None = Field(default=None, min_length=1, max_length=256)
    ip: IPvAnyAddress | None = None
    src_ip: IPvAnyAddress | None = None
    class_uid: int | None = Field(default=None, strict=True, ge=0, le=2**31 - 1)
    activity_id: int | None = Field(default=None, strict=True, ge=0, le=2**31 - 1)
    status_id: int | None = Field(default=None, strict=True, ge=0, le=2**31 - 1)
    host: str | None = Field(default=None, min_length=1, max_length=256)
    file_hash: str | None = Field(
        default=None, pattern=r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$"
    )
    start_time: AwareDatetime | None = None
    after_time: AwareDatetime | None = None
    end_time: AwareDatetime | None = None
    limit: int = Field(default=20, strict=True, ge=1, le=100)
    cursor: Cursor | None = None

    @field_validator("file_hash")
    @classmethod
    def _lower(cls, value: str | None) -> str | None:
        return value.lower() if value else value

    @model_validator(mode="after")
    def _check_range(self) -> "QueryIn":
        if (
            self.start_time is not None
            and self.end_time is not None
            and self.start_time >= self.end_time
        ):
            raise ValueError("start_time debe ser anterior a end_time")
        return self


class LogMatch(BaseModel):
    id: int
    artifact_id: str
    source_ref: str
    parser: str
    time_utc: AwareDatetime
    time_original: str
    tz_source: TzSource
    class_uid: int
    activity_id: int | None
    status_id: int | None
    user: str | None
    host: str | None
    src_ip: IPvAnyAddress | None
    dst_ip: IPvAnyAddress | None

    @field_validator("time_utc")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


class QueryPage(BaseModel):
    events: list[LogMatch]
    next_cursor: Cursor | None


def query(args: QueryIn, ctx: ToolContext) -> ToolOutput:
    page = ctx.query_logs(args)
    preview = [
        {
            **match.model_dump(mode="json", exclude={"time_original"}),
            "user": match.user[:64] if match.user else None,
            "host": match.host[:64] if match.host else None,
        }
        for match in page.events[:2]
    ]
    # Reserva espacio para el cursor aunque un registro tenga texto con muchos escapes JSON.
    while preview and len(json.dumps(preview, ensure_ascii=False).encode()) > 3000:
        preview.pop()
    return ToolOutput(
        status="ok" if page.events else "no_results",
        data=page,
        summary={
            "count": len(page.events),
            "next_cursor": page.next_cursor.model_dump(mode="json") if page.next_cursor else None,
            "last_time_utc": page.events[-1].time_utc.isoformat() if page.events else None,
            "preview": preview,
        },
    )


SPEC = ToolSpec(
    name="logs.query",
    version="1",
    description=(
        "Consulta eventos normalizados del caso. Filtros exactos por usuario, host e IP "
        "de origen o destino. src_ip busca solo el origen. Filtra también por clase, actividad "
        "o estado OCSF. start_time es inclusivo, after_time y end_time son exclusivos. "
        "Usa next_cursor como cursor con los mismos filtros para continuar."
    ),
    permission="read",
    input_model=QueryIn,
    output_model=QueryPage,
    timeout_s=10,
)
