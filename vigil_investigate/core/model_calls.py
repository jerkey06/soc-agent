"""Llamadas al modelo dentro de un caso, cada una registrada en el ledger (diseño §4.3).

Se registran proveedor, modelo, versión del prompt, tokens, costo y los hashes de la
petición y la respuesta, también cuando la llamada falla: los datos pudieron salir igual.
Los límites por investigación (H1-12) suman los tokens de estas entradas. Antes de cada
llamada se aplican la política de datos del caso (H1-13) y el presupuesto de tokens. Con la
política remote_pseudonymized y un proveedor remoto, los mensajes salen seudonimizados y la
respuesta se restaura antes de devolverla (H3-13).
"""

import hashlib
import json
import logging
import time
from collections.abc import Sequence

from pydantic import BaseModel
from sqlalchemy.engine import Connection

from vigil_investigate.core import limits as case_limits
from vigil_investigate.core import policy, pseudonyms, states
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.evidence import ledger
from vigil_investigate.llm.base import (
    LLMError,
    LLMProvider,
    LLMResponse,
    Message,
    ToolDef,
    request_key,
)
from vigil_investigate.observability import log_context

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

    Si la política del caso no admite el proveedor (PolicyViolation) o el presupuesto de
    tokens está agotado (LimitExceeded), no se llama al proveedor: se registra la llamada
    como blocked, el caso pasa a esperar al analista y se lanza la excepción."""
    record = {
        "prompt_version": prompt_version,
        "request_sha256": request_key(messages, tools, response_schema),
    }
    started = time.monotonic()
    with log_context(case_id=case_id):
        case = states.get(conn, case_id)
        reason = policy.violation(case.data_policy, provider)
        error: type[LLMError] = policy.PolicyViolation
        if reason is None:
            limit = limits or case_limits.Limits.from_env()
            reason = case_limits.check(conn, case_id, limit, "tokens")
            error = case_limits.LimitExceeded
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
            raise error(reason)
        masker = None
        sent = messages
        if case.data_policy is DataPolicy.REMOTE_PSEUDONYMIZED and getattr(
            provider, "remote", True
        ):
            masker = pseudonyms.Pseudonymizer(pseudonyms.known_entities(conn, case_id))
            sent = masker.messages(messages)
            record["pseudonyms"] = len(masker.forward)
        try:
            response = provider.complete(sent, tools, response_schema)
            if masker is not None:
                response = masker.restore(response)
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
