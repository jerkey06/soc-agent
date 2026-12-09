"""Reputación de un IOC fuera de cualquier caso (`soc reputation`)."""

from sqlalchemy.engine import Connection

from soc_agent.core import intel
from soc_agent.domain.intel import AggregateVerdict
from soc_agent.tools.intel import IntelProvider
from soc_agent.tools.intel.guards import blocked, internal_suffixes, needs_approval
from soc_agent.tools.intel.lookup import providers_from_env
from soc_agent.tools.ioc import Ioc, find_iocs, ioc_id


def check_reputation(
    conn: Connection,
    text: str,
    allow_params: bool = False,
    providers: list[IntelProvider] | None = None,
) -> AggregateVerdict:
    """Consulta el primer IOC de text con las mismas salvaguardas que intel.lookup.

    El analista lo escribe a mano, así que --permitir-parametros es su aprobación explícita
    para una URL con parámetros; los bloqueos (IP no públicas, dominios internos) no se levantan.
    """
    found = next(find_iocs(text), None)
    if found is None:
        raise ValueError("No se reconoce un IOC (IP, dominio, URL, hash o correo)")
    kind, value = found
    ioc = Ioc(id=ioc_id(kind, value), kind=kind, value=value, count=1, refs=[])
    if why := blocked(ioc, internal_suffixes()):
        raise ValueError(f"{value} nunca se consulta fuera: {why}")
    if (why := needs_approval(ioc)) and not allow_params:
        raise ValueError(f"{why}; repite con --permitir-parametros si quieres enviarla")
    providers = providers_from_env() if providers is None else providers
    if not providers:
        raise ValueError("No hay proveedores de inteligencia activados (SOC_INTEL_PROVIDERS)")
    return intel.reputation(conn, providers, ioc)
