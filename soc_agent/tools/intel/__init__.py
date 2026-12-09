"""Proveedores de inteligencia de amenazas (H3-02 en adelante).

Cada proveedor implementa IntelProvider. La caché, la cuota y los reintentos no son cosa
del proveedor: los aplica soc_agent.core.intel.lookup para todos por igual.
"""

from typing import Protocol

from soc_agent.domain.intel import IocKind, ProviderVerdict
from soc_agent.tools.ioc import Ioc


class ProviderError(Exception):
    """Fallo al consultar. retryable: vale la pena reintentar (red, 429, 5xx)."""

    def __init__(
        self, message: str, retryable: bool = False, retry_after: float | None = None
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.retry_after = retry_after  # segundos que pide el proveedor (Retry-After)


class IntelProvider(Protocol):
    name: str
    kinds: frozenset[IocKind]  # tipos de IOC que sabe consultar
    per_minute: int | None  # cuota del proveedor; None = sin límite conocido
    per_day: int | None
    ttl_s: int  # cuánto vale un veredicto en caché

    def lookup(self, ioc: Ioc) -> ProviderVerdict:
        """Consulta un IOC. Lanza ProviderError si no hay respuesta válida."""
        ...
