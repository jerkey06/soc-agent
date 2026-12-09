"""Proveedores de inteligencia de amenazas (H3-02 en adelante).

Cada proveedor implementa IntelProvider. La caché, la cuota y los reintentos no son cosa
del proveedor: los aplica vigil_investigate.core.intel.lookup para todos por igual.
"""

import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Protocol
from urllib.parse import urlsplit

from vigil_investigate.domain.intel import IocKind, ProviderVerdict
from vigil_investigate.tools.ioc import Ioc


class ProviderError(Exception):
    """Fallo al consultar. retryable: vale la pena reintentar (red, 429, 5xx)."""

    def __init__(
        self, message: str, retryable: bool = False, retry_after: float | None = None
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.retry_after = retry_after  # segundos que pide el proveedor (Retry-After)


# (url, cabeceras, timeout) -> (estado HTTP, Retry-After, cuerpo). Inyectable en pruebas.
Get = Callable[[str, dict[str, str], float], tuple[int, str | None, bytes]]


def http_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, str | None, bytes]:
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, None, response.read(8 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Retry-After"), e.read(64 * 1024)
    except (urllib.error.URLError, TimeoutError) as e:
        host = urlsplit(url).hostname
        reason = getattr(e, "reason", e)
        raise ProviderError(f"no se pudo contactar con {host}: {reason}", retryable=True) from None


def retry_after(value: str | None) -> float | None:
    """Segundos de Retry-After; None si falta o viene como fecha HTTP."""
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None


class IntelProvider(Protocol):
    name: str
    kinds: frozenset[IocKind]  # tipos de IOC que sabe consultar
    per_minute: int | None  # cuota del proveedor; None = sin límite conocido
    per_day: int | None
    ttl_s: int  # cuánto vale un veredicto en caché

    def lookup(self, ioc: Ioc) -> ProviderVerdict:
        """Consulta un IOC. Lanza ProviderError si no hay respuesta válida."""
        ...
