"""Parser de PowerShell Script Block Logging (Microsoft-Windows-PowerShell/Operational, 4104).

Un bloque largo llega partido en varios registros 4104 con el mismo ScriptBlockId
(MessageNumber de MessageTotal). Se reensambla y se emite un evento por bloque; un bloque al
que le faltan partes se emite igual, marcado como incompleto y declarado como limitación.
Mismos formatos de entrada que windows_security.
"""

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from vigil_investigate.domain.events import Event, OcsfClass, TzSource
from vigil_investigate.tools.logs.windows_security import (
    PENDING,
    Options,
    Stats,
    WindowsSecurityParser,
    _int,
    _Record,
    _value,
)

NAME = "powershell"
VERSION = 1
PARSER = f"{NAME}@{VERSION}"
PROVIDER = "Microsoft-Windows-PowerShell"
EVENT_ID = 4104
EXECUTE = 1  # OCSF Script Activity: Execute
MAX_SCRIPT = 256 * 1024  # el texto completo sigue en raw
MAX_PARTS = 10_000


@dataclass
class PowerShellStats(Stats):
    incomplete: int = 0

    def limitations(self, artifact_id: str) -> list[str]:
        out = super().limitations(artifact_id)
        if self.incomplete:
            out.append(
                f"{self.incomplete} bloques de script de {artifact_id} están incompletos "
                "(faltan partes 4104) y se analizaron con lo disponible"
            )
        return out


@dataclass
class _Block:
    total: int
    first: tuple[int, _Record]  # (n, registro) de la parte más baja vista
    parts: dict[int, tuple[str, str]] = field(default_factory=dict)  # número → (texto, raw)


class PowerShellParser(WindowsSecurityParser):
    def __init__(self, options: Options) -> None:
        super().__init__(options)
        self.stats = PowerShellStats(parser=PARSER, scope=f"{EVENT_ID} de {PROVIDER}")
        self._blocks: dict[str, _Block] = {}

    def _event(self, n: int, r: _Record) -> Event | None:
        if r.event_id != EVENT_ID or (r.provider is not None and r.provider != PROVIDER):
            return None
        self._when(r)  # una parte con hora ilegible se cuenta como no reconocida
        number = _int(r.data.get("MessageNumber")) or 1
        total = _int(r.data.get("MessageTotal")) or 1
        if not 1 <= number <= total <= MAX_PARTS:
            raise ValueError("MessageNumber fuera de rango")
        block_id = _value(r.data.get("ScriptBlockId")) or f"entry:{n}"
        block = self._blocks.setdefault(block_id, _Block(total=total, first=(n, r)))
        if number < _int(block.first[1].data.get("MessageNumber") or "1"):
            block.first = (n, r)
        block.parts.setdefault(number, (r.data.get("ScriptBlockText") or "", r.raw))
        if len(block.parts) < block.total:
            return PENDING
        del self._blocks[block_id]
        return self._block_event(block_id, block)

    def _finish(self) -> Iterator[Event]:
        for block_id, block in list(self._blocks.items()):
            self.stats.incomplete += 1
            yield self._block_event(block_id, block)
        self._blocks.clear()

    def _block_event(self, block_id: str, block: _Block) -> Event:
        n, r = block.first
        ordered = [block.parts[k] for k in sorted(block.parts)]
        text = "".join(t for t, _ in ordered)
        attributes: dict[str, Any] = {
            "event_id": EVENT_ID,
            "script_block_id": block_id,
            "parts": len(block.parts),
            "parts_total": block.total,
            "complete": len(block.parts) == block.total,
            "script_block_text": text[:MAX_SCRIPT],
        }
        if len(text) > MAX_SCRIPT:
            attributes["script_truncated"] = True
        if r.record_id is not None:
            attributes["record_id"] = r.record_id
        if path := _value(r.data.get("Path")):
            attributes["path"] = path
        if sid := _value(r.user_sid):
            attributes["user_sid"] = sid
        return Event(
            investigation_id=self.options.investigation_id,
            artifact_id=self.options.artifact_id,
            source_ref=self._ref(n, r),
            time_utc=self._when(r),
            time_original=r.system_time,
            tz_source=TzSource.EXPLICIT,
            class_uid=OcsfClass.SCRIPT_ACTIVITY,
            activity_id=EXECUTE,
            host=_value(r.computer),
            attributes=attributes,
            parser=PARSER,
            raw="\n".join(raw for _, raw in ordered),
        )
