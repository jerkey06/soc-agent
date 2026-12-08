"""Llamadas al modelo dentro de un caso, cada una registrada en el ledger (diseño §4.3).

Se registran proveedor, modelo, versión del prompt, tokens, costo y los hashes de la
petición y la respuesta, también cuando la llamada falla: los datos pudieron salir igual.
Los límites por investigación (H1-12) suman los tokens de estas entradas.
"""

import hashlib
import json
import logging
import time
from collections.abc import Sequence

from pydantic import BaseModel
from sqlalchemy.engine import Connection

from soc_agent.core import limits as case_limits
from soc_agent.evidence import ledger
from soc_agent.llm.base import LLMError, LLMProvider, LLMResponse, Message, ToolDef, request_key
from soc_agent.observability import log_context

log = logging.getLogger(__name__)


def call_model(
    conn: Connection,
    provider: LLMProvider,
    case_id: str,
    prompt_version: str,
    messages: Sequence[Message],
    tools: Sequence[ToolDef] = (),
    response_schema: type[BaseModel] | None = None,
    limits: case_limits.Limits | None = None,
) -> LLMResponse:
    """Llama al modelo y lo deja en el ledger del caso. Los errores se registran y se
    relanzan; la entrada sobrevive solo si quien llama confirma la transacción.

    Con el presupuesto de tokens agotado no se llama al proveedor: se registra la llamada
    como blocked, el caso pasa a esperar al analista y se lanza LimitExceeded."""
    record = {
        "prompt_version": prompt_version,
        "request_sha256": request_key(messages, tools, response_schema),
    }
    started = time.monotonic()
    with log_context(case_id=case_id):
        reason = case_limits.check(conn, case_id, limits or case_limits.Limits.from_env(), "tokens")
        if reason:
            record |= {
                "provider": provider.name,
                "model": provider.model,
                "status": "blocked",
                "error": reason,
            }
            ledger.append(conn, case_id, "llm_call", record)
            log.warning("llamada al modelo bloqueada", extra=record)
            case_limits.pause(conn, case_id, reason)
            raise case_limits.LimitExceeded(reason)
        try:
            response = provider.complete(messages, tools, response_schema)
        except LLMError as e:
            record |= {
                "provider": provider.name,
                "model": provider.model,
                "status": "error",
                "error": str(e)[:300],
                "duration_ms": int((time.monotonic() - started) * 1000),
            }
            ledger.append(conn, case_id, "llm_call", record)
            log.warning("llamada al modelo fallida", extra=record)
            raise

        canonical = json.dumps(
            response.model_dump(mode="json"), sort_keys=True, ensure_ascii=False
        ).encode()
        record |= {
            "provider": response.provider,
            "upstream_provider": response.upstream_provider,
            "model": response.model,
            "status": "ok",
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
            "cost_micro": response.usage.cost_micro,
            "tool_calls": len(response.tool_calls),
            "response_sha256": hashlib.sha256(canonical).hexdigest(),
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
        ledger.append(conn, case_id, "llm_call", record)
        log.info("llamada al modelo", extra=record)
    return response
