"""Política de datos por caso (diseño técnico §9): qué proveedores LLM pueden recibir datos.

Se aplica en código antes de cada llamada al modelo (core.model_calls), no en el prompt. Un
caso nace en local salvo que se pida otra cosa, y pasar a remoto lo decide un analista:
queda en human_action y en el ledger.
"""

import logging
import secrets
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.core import states
from vigil_investigate.domain.models import DataPolicy, Investigation
from vigil_investigate.evidence import ledger
from vigil_investigate.llm.base import LLMError, LLMProvider
from vigil_investigate.observability import log_context
from vigil_investigate.storage.tables import human_action, investigation

log = logging.getLogger(__name__)


class PolicyViolation(LLMError):
    """La llamada al modelo no se hizo porque la política del caso no lo permite."""


def violation(policy: DataPolicy, provider: LLMProvider) -> str | None:
    # Un proveedor que no declara remote se trata como remoto: ante la duda, no sale nada.
    if policy is DataPolicy.LOCAL and getattr(provider, "remote", True):
        return f"la política del caso es solo local y {provider.name} es un proveedor remoto"
    return None


def set_policy(
    conn: Connection,
    case_id: str,
    policy: DataPolicy,
    analyst: str,
    reason: str | None = None,
) -> Investigation:
    """Cambia la política del caso. Solo un analista: el agente nunca se autoriza a sí mismo."""
    if not analyst:
        raise ValueError("Cambiar la política de datos requiere un analista")
    case = states.get(conn, case_id)
    if case.data_policy is policy:
        return case
    now = datetime.now(UTC)
    conn.execute(
        sa.update(investigation)
        .where(investigation.c.id == case_id)
        .values(data_policy=policy, updated_at=now)
    )
    conn.execute(
        sa.insert(human_action).values(
            id=f"HA-{secrets.token_hex(6)}",
            investigation_id=case_id,
            user=analyst,
            action=f"data_policy:{policy.value}",
            reason=reason,
            created_at=now,
        )
    )
    change = {"from": case.data_policy.value, "to": policy.value, "by": analyst, "reason": reason}
    ledger.append(conn, case_id, "data_policy_changed", change, created_at=now)
    with log_context(case_id=case_id):
        log.info(
            "política de datos cambiada",
            extra={"from_policy": change["from"], "to_policy": change["to"]},
        )
    return case.model_copy(update={"data_policy": policy, "updated_at": now})
