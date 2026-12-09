"""Consulta de un IOC a un proveedor con caché, cuota y reintentos (H3-02).

Cada petición enviada, también la fallida, queda como fila de intel_result. La última
respuesta válida dentro del TTL del proveedor es la caché; las filas de la última ventana
son la cuenta de la cuota, así que la cuota se respeta entre ejecuciones.

Nunca lanza por fallos del proveedor: devuelve UNVERIFIED con el motivo, que es lo que el
informe debe decir ("no verificado"), no un error del agente.
"""

import logging
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import sqlalchemy as sa
from pydantic import ValidationError
from sqlalchemy.engine import Connection

from vigil_investigate.domain.intel import (
    AggregateVerdict,
    IntelVerdict,
    ProviderVerdict,
    aggregate,
)
from vigil_investigate.evidence import ledger
from vigil_investigate.storage.tables import evidence, human_action, intel_result
from vigil_investigate.tools.intel import IntelProvider, ProviderError
from vigil_investigate.tools.intel.guards import blocked, internal_suffixes
from vigil_investigate.tools.ioc import Ioc

log = logging.getLogger(__name__)

MAX_ATTEMPTS = 3
BASE_DELAY_S = 1.0  # espera creciente: 1 s, 2 s, 4 s…
MAX_DELAY_S = 30.0  # un Retry-After mayor se trata como no disponible
MAX_QUOTA_WAIT_S = 60.0  # se espera a que se libere la cuota por minuto, no la diaria

Clock = Callable[[], datetime]


def _now() -> datetime:
    return datetime.now(UTC)


def lookup(
    conn: Connection,
    provider: IntelProvider,
    ioc: Ioc,
    now: Clock = _now,
    sleep: Callable[[float], None] = time.sleep,
) -> ProviderVerdict:
    def unverified(reason: str) -> ProviderVerdict:
        return ProviderVerdict(
            provider=provider.name,
            ioc_kind=ioc.kind,
            ioc_value=ioc.value,
            verdict=IntelVerdict.UNVERIFIED,
            error=reason,
            requested_at=now(),
        )

    if ioc.kind not in provider.kinds:
        return unverified(f"{provider.name} no consulta IOC de tipo {ioc.kind}")
    if (hit := _cached(conn, provider, ioc, now())) is not None:
        return hit

    reason = "sin intentos"
    for attempt in range(1, MAX_ATTEMPTS + 1):
        wait = _quota_wait(conn, provider, now())
        if wait is None:
            return unverified(f"cuota diaria de {provider.name} agotada")
        if wait > MAX_QUOTA_WAIT_S:
            return unverified(f"cuota por minuto de {provider.name} agotada")
        if wait > 0:
            sleep(wait)
        try:
            answer = _check(provider.lookup(ioc), provider, ioc)
        except ProviderError as e:
            reason, retryable, retry_after = str(e)[:500], e.retryable, e.retry_after
        except OSError as e:  # el adaptador no tradujo un fallo de red (incluye timeouts)
            reason, retryable, retry_after = f"{type(e).__name__}: {e}"[:500], True, None
        else:
            return _store(conn, answer.model_copy(update={"requested_at": now()}))
        _store(conn, unverified(reason))  # la petición fallida también gasta cuota
        log.warning(
            "consulta de inteligencia fallida",
            extra={"provider": provider.name, "attempt": attempt, "retryable": retryable},
        )
        if not retryable or attempt == MAX_ATTEMPTS:
            break
        delay = retry_after if retry_after is not None else BASE_DELAY_S * 2 ** (attempt - 1)
        if delay > MAX_DELAY_S:
            break
        sleep(delay)
    return unverified(reason)


def _check(answer: ProviderVerdict, provider: IntelProvider, ioc: Ioc) -> ProviderVerdict:
    """El proveedor responde sobre lo que se le preguntó, no sobre otra cosa."""
    if (answer.provider, answer.ioc_kind, answer.ioc_value) != (provider.name, ioc.kind, ioc.value):
        raise ProviderError("la respuesta no corresponde al IOC consultado")
    if answer.verdict is IntelVerdict.UNVERIFIED:
        raise ProviderError(answer.error or "el proveedor no pudo verificar el IOC")
    return answer


def _cached(
    conn: Connection, provider: IntelProvider, ioc: Ioc, at: datetime
) -> ProviderVerdict | None:
    c = intel_result.c
    row = conn.execute(
        sa.select(intel_result)
        .where(
            c.provider == provider.name,
            c.ioc_kind == ioc.kind,
            c.ioc_value == ioc.value,
            c.verdict != IntelVerdict.UNVERIFIED,
            c.requested_at >= at - timedelta(seconds=provider.ttl_s),
        )
        .order_by(c.requested_at.desc())
        .limit(1)
    ).first()
    if row is None:
        return None
    try:
        fields = row._asdict()
        fields.pop("id")
        return ProviderVerdict(**fields, cached=True)
    except ValidationError:  # fila de una versión anterior que ya no valida: se ignora
        return None


def _quota_wait(conn: Connection, provider: IntelProvider, at: datetime) -> float | None:
    """Segundos hasta poder enviar otra petición; None si la cuota diaria está agotada."""
    c = intel_result.c
    if provider.per_day is not None:
        used = conn.execute(
            sa.select(sa.func.count()).where(
                c.provider == provider.name, c.requested_at > at - timedelta(days=1)
            )
        ).scalar_one()
        if used >= provider.per_day:
            return None
    if provider.per_minute is None:
        return 0.0
    # La petición que sale de la ventana cuando quede sitio para una más.
    oldest = conn.execute(
        sa.select(c.requested_at)
        .where(c.provider == provider.name, c.requested_at > at - timedelta(minutes=1))
        .order_by(c.requested_at.desc())
        .offset(provider.per_minute - 1)
        .limit(1)
    ).scalar()
    if oldest is None:
        return 0.0
    return max(0.0, (oldest + timedelta(minutes=1) - at).total_seconds())


def _store(conn: Connection, verdict: ProviderVerdict) -> ProviderVerdict:
    conn.execute(sa.insert(intel_result).values(**verdict.model_dump(exclude={"cached"})))
    return verdict


def reputation(
    conn: Connection,
    providers: list[IntelProvider],
    ioc: Ioc,
    local_evidence: bool = False,
    now: Clock = _now,
    sleep: Callable[[float], None] = time.sleep,
) -> AggregateVerdict:
    """Consulta el IOC en cada proveedor y agrega los veredictos."""
    if not providers:
        raise ValueError("no hay proveedores de inteligencia configurados")
    verdicts = [lookup(conn, p, ioc, now, sleep) for p in providers]
    return aggregate(verdicts, local_evidence)


# --- IOC del caso y aprobaciones (H3-06) ---

APPROVAL = "intel_lookup_approved"


def find_ioc(conn: Connection, case_id: str, ioc_id: str) -> Ioc | None:
    """Busca el IOC en las evidencias de ioc.extract del caso (la más reciente)."""
    row = conn.execute(
        sa.select(evidence.c.content)
        .where(
            evidence.c.investigation_id == case_id,
            evidence.c.kind == "ioc.extract.output",
            evidence.c.content["iocs"].contains([{"id": ioc_id}]),
        )
        .order_by(evidence.c.created_at.desc())
        .limit(1)
    ).first()
    if row is None:
        return None
    found = next((i for i in row.content["iocs"] if i.get("id") == ioc_id), None)
    return Ioc.model_validate(found) if found else None


def lookup_approved(conn: Connection, case_id: str, ioc_id: str) -> bool:
    return (
        conn.execute(
            sa.select(sa.literal(1)).where(
                human_action.c.investigation_id == case_id,
                human_action.c.action == f"{APPROVAL}:{ioc_id}",
            )
        ).first()
        is not None
    )


def approve_lookup(
    conn: Connection, case_id: str, ioc_id: str, analyst: str, reason: str | None = None
) -> Ioc:
    """Un analista aprueba consultar fuera un IOC que lo requiere (URL con parámetros).

    No anula las salvaguardas: una IP no pública o un dominio interno no se aprueba nunca.
    """
    if not analyst:
        raise ValueError("Aprobar una consulta externa requiere un analista")
    ioc = find_ioc(conn, case_id, ioc_id)
    if ioc is None:
        raise LookupError(f"{ioc_id} no es un IOC extraído en el caso {case_id}")
    if why := blocked(ioc, internal_suffixes()):
        raise ValueError(f"{ioc_id} nunca se consulta fuera: {why}")
    if lookup_approved(conn, case_id, ioc_id):
        return ioc
    now = datetime.now(UTC)
    conn.execute(
        sa.insert(human_action).values(
            id=f"HA-{secrets.token_hex(6)}",
            investigation_id=case_id,
            user=analyst,
            action=f"{APPROVAL}:{ioc_id}",
            reason=reason,
            created_at=now,
        )
    )
    ledger.append(
        conn,
        case_id,
        APPROVAL,
        {"ioc_id": ioc_id, "kind": ioc.kind, "value": ioc.value, "by": analyst, "reason": reason},
        created_at=now,
    )
    return ioc
