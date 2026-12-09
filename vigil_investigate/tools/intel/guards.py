"""Salvaguardas de salida (H3-06): qué IOC pueden salir a un proveedor externo.

- Las IP no públicas (privadas, reservadas, de documentación) nunca se consultan.
- Los dominios internos nunca se consultan: los sufijos de red local de siempre más los de
  VIGIL_INTERNAL_DOMAINS (p. ej. "corp.acme.com,acme.local").
- Una URL con parámetros o fragmento puede llevar tokens o datos del caso: necesita la
  aprobación del analista para ese IOC.
- Los hashes salen tal cual: nunca se envía un archivo (ningún proveedor lo admite aquí).
"""

from ipaddress import ip_address
from urllib.parse import urlsplit

from vigil_investigate.settings import get_env
from vigil_investigate.tools.ioc import Ioc

INTERNAL_SUFFIXES = frozenset(
    {"local", "localhost", "internal", "intranet", "lan", "home", "corp", "localdomain",
     "home.arpa", "arpa", "invalid"}
)  # fmt: skip


def internal_suffixes() -> frozenset[str]:
    extra = get_env("VIGIL_INTERNAL_DOMAINS", "")
    return INTERNAL_SUFFIXES | {s.strip().strip(".").lower() for s in extra.split(",") if s.strip()}


def _internal_host(host: str, suffixes: frozenset[str]) -> str | None:
    host = host.strip("[]").rstrip(".").lower()
    try:
        ip = ip_address(host)
    except ValueError:
        pass
    else:
        return None if ip.is_global else f"{host} no es una IP pública"
    if "." not in host:
        return f"{host} es un nombre de red local"
    for suffix in suffixes:
        if host == suffix or host.endswith("." + suffix):
            return f"{host} es un dominio interno ({suffix})"
    return None


def blocked(ioc: Ioc, suffixes: frozenset[str]) -> str | None:
    """Motivo por el que el IOC nunca puede salir, o None."""
    if ioc.kind in ("ip", "domain"):
        return _internal_host(ioc.value, suffixes)
    if ioc.kind == "email":
        return _internal_host(ioc.value.rsplit("@", 1)[-1], suffixes)
    if ioc.kind == "url":
        try:
            host = urlsplit(ioc.value).hostname
        except ValueError:
            return "la URL no se puede analizar"
        return _internal_host(host, suffixes) if host else "la URL no tiene host"
    return None


def needs_approval(ioc: Ioc) -> str | None:
    """Motivo por el que el IOC necesita la aprobación del analista, o None."""
    if ioc.kind == "url":
        url = urlsplit(ioc.value)
        if url.query or url.fragment or url.username or url.password:
            return "la URL lleva parámetros que pueden contener datos del caso"
    return None
