"""Límites por investigación (diseño técnico §4.3).

Cuentan lo que ya está en el ledger del caso: llamadas a herramientas (ejecutadas o
rechazadas, para cortar también un LLM que insiste con llamadas inválidas) y tokens de las
llamadas al modelo. Al agotarse uno, el caso pasa a ESPERANDO_ANALISTA con el motivo: nunca
se completa con suposiciones. Desde ahí el analista decide analizar con lo que hay
(ANALIZADA, normalmente Inconclusive).
"""

from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.engine import Connection

from vigil_investigate.core import states
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.domain.models import LedgerEntry
from vigil_investigate.evidence import ledger
from vigil_investigate.llm.base import LLMError
from vigil_investigate.settings import get_env

TOOL_ENTRIES = {"tool_run", "tool_rejected"}


class LimitExceeded(LLMError):
    """La llamada al modelo no se hizo porque el caso agotó su presupuesto."""


class Limits(BaseModel):
    model_config = ConfigDict(frozen=True)

    max_tool_calls: int = Field(default=30, gt=0)
    max_tokens: int = Field(default=200_000, gt=0)  # entrada + salida, todo el caso

    @classmethod
    def from_env(cls) -> "Limits":
        """VIGIL_MAX_TOOL_CALLS y VIGIL_MAX_TOKENS; sin definir, los valores del diseño."""
        values = {}
        for field, var in (
            ("max_tool_calls", "VIGIL_MAX_TOOL_CALLS"),
            ("max_tokens", "VIGIL_MAX_TOKENS"),
        ):
            raw = get_env(var)
            if raw:
                try:
                    values[field] = int(raw)
                except ValueError:
                    raise ValueError(f"{var} debe ser un entero: {raw!r}") from None
        return cls(**values)


class CaseUsage(BaseModel):
    tool_calls: int = 0
    tokens: int = 0


def usage_from_entries(entries: Iterable[LedgerEntry]) -> CaseUsage:
    tool_calls = tokens = 0
    for e in entries:
        if e.entry_type in TOOL_ENTRIES:
            tool_calls += 1
        elif e.entry_type == "llm_call":
            tokens += int(e.content.get("input_tokens") or 0)
            tokens += int(e.content.get("output_tokens") or 0)
    return CaseUsage(tool_calls=tool_calls, tokens=tokens)


def exceeded(usage: CaseUsage, limits: Limits, kind: str) -> str | None:
    """Motivo si el límite de kind ("tool" o "tokens") ya está agotado; None si queda margen."""
    if kind == "tool" and usage.tool_calls >= limits.max_tool_calls:
        return f"límite de llamadas a herramientas agotado ({usage.tool_calls}/{limits.max_tool_calls})"
    if kind == "tokens" and usage.tokens >= limits.max_tokens:
        # shortcut: se comprueba antes de cada llamada, así que la última puede pasarse del
        # presupuesto; basta como tope de costo. Si hiciera falta exacto, pasar max_tokens al
        # proveedor con lo que queda.
        return f"presupuesto de tokens agotado ({usage.tokens}/{limits.max_tokens})"
    return None


def check(conn: Connection, case_id: str, limits: Limits, kind: str) -> str | None:
    # shortcut: recorre el ledger del caso en cada comprobación; con los límites del MVP
    # son cientos de entradas. Si crece, guardar contadores en investigation.
    return exceeded(usage_from_entries(ledger.entries(conn, case_id)), limits, kind)


def pause(conn: Connection, case_id: str, reason: str) -> None:
    """Deja el caso esperando al analista, si el agente puede llevarlo ahí desde su estado."""
    case = states.get(conn, case_id)
    if (
        case.state not in states.ANALYST_ONLY
        and S.ESPERANDO_ANALISTA in states.TRANSITIONS[case.state]
    ):
        states.transition(conn, case_id, S.ESPERANDO_ANALISTA, reason=reason)
