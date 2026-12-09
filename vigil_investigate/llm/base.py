"""Interfaz única de proveedor LLM (diseño técnico §4.3).

Cada adaptador traduce estos tipos al formato de su API. El LLM solo propone: las llamadas a
herramientas que devuelve las valida y ejecuta el núcleo (core.tools.ToolRunner).
"""

import hashlib
import json
from collections.abc import Sequence
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict


class LLMError(RuntimeError):
    """El proveedor no respondió o respondió con un error."""


class LLMOutputError(LLMError):
    """El modelo respondió, pero no con el formato pedido (JSON o argumentos inválidos)."""


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ToolCall(_Frozen):
    id: str
    name: str
    arguments: dict[str, Any]


class Message(_Frozen):
    role: Literal["system", "user", "assistant", "tool"]
    content: str | None = None
    tool_calls: list[ToolCall] = []  # solo en role="assistant"
    tool_call_id: str | None = None  # solo en role="tool"


class ToolDef(_Frozen):
    """Lo que ve el modelo de una herramienta: nombre, descripción y JSON Schema de entrada."""

    name: str
    description: str
    parameters: dict[str, Any]


class Usage(_Frozen):
    input_tokens: int = 0
    output_tokens: int = 0
    # Millonésimas de la unidad del proveedor (créditos de OpenRouter ≈ USD). Entero porque
    # el ledger no admite floats; None si el proveedor no informa el costo.
    cost_micro: int | None = None


class LLMResponse(_Frozen):
    provider: str
    model: str  # el que respondió de verdad; puede diferir del pedido si hubo respaldo
    upstream_provider: str | None = None  # quién recibió los datos detrás de un agregador
    content: str | None = None
    tool_calls: list[ToolCall] = []
    structured: dict[str, Any] | None = None  # ya validado contra response_schema
    finish_reason: str | None = None
    usage: Usage = Usage()


class LLMProvider(Protocol):
    name: str
    model: str
    remote: bool  # si los datos salen de la máquina (política de datos del caso)

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolDef] = (),
        response_schema: type[BaseModel] | None = None,
    ) -> LLMResponse: ...


def request_key(
    messages: Sequence[Message],
    tools: Sequence[ToolDef] = (),
    response_schema: type[BaseModel] | None = None,
) -> str:
    """SHA-256 de la petición, sin el modelo: identifica la llamada en el ledger y en las
    grabaciones."""
    request = {
        "messages": [m.model_dump(mode="json") for m in messages],
        "tools": [t.model_dump(mode="json") for t in tools],
        "schema": response_schema.model_json_schema() if response_schema else None,
    }
    canonical = json.dumps(request, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def validate_structured(content: str | None, schema: type[BaseModel]) -> dict[str, Any]:
    try:
        return schema.model_validate_json(content or "").model_dump(mode="json")
    except ValueError as e:  # ValidationError incluido
        raise LLMOutputError(f"la respuesta no cumple {schema.__name__}: {e}") from None
