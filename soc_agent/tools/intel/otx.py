"""Conector de AlienVault OTX (H3-03): sección "general" de la API DirectConnect v1.

GET https://otx.alienvault.com/api/v1/indicators/{tipo}/{valor}/general, con la clave en
X-OTX-API-KEY. La clave es opcional: la API responde también sin ella.

OTX no da un veredicto, solo pulses (informes de la comunidad) y validaciones. Que un IOC
aparezca en pulses no basta: example.com y el hash del archivo vacío aparecen en decenas.
Por eso:
- una validación "whitelist" o un falso positivo declarado → CLEAN;
- uno o más pulses → SUSPICIOUS (positivo de una sola fuente; la corroboración es de H3-05);
- sin pulses → UNKNOWN; 404 → UNKNOWN.
OTX no consulta correos.
"""

import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any
from urllib.parse import quote

from soc_agent.domain.intel import IntelVerdict, ProviderVerdict
from soc_agent.tools.intel import ProviderError
from soc_agent.tools.ioc import Ioc

BASE = "https://otx.alienvault.com"
MAX_PULSES = 10  # pulses guardados en raw; el total va en detections

# (url, cabeceras, timeout) -> (estado HTTP, Retry-After, cuerpo). Inyectable en pruebas.
Get = Callable[[str, dict[str, str], float], tuple[int, str | None, bytes]]


def _urllib_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, str | None, bytes]:
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, None, response.read(8 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Retry-After"), e.read(64 * 1024)
    except (urllib.error.URLError, TimeoutError) as e:
        reason = getattr(e, "reason", e)
        raise ProviderError(f"no se pudo contactar con OTX: {reason}", retryable=True) from None


def _paths(ioc: Ioc) -> tuple[str, str]:
    """(tipo de la API, tipo de la página web) para el IOC."""
    if ioc.kind == "ip":
        return ("IPv6" if ip_address(ioc.value).version == 6 else "IPv4"), "ip"
    if ioc.kind == "domain":
        # shortcut: sin lista de sufijos públicos, más de dos etiquetas se toma como host
        # (c2.bad.example) y dos como dominio; falla en dominios tipo ejemplo.co.uk.
        kind = "hostname" if ioc.value.count(".") >= 2 else "domain"
        return kind, kind
    if ioc.kind == "url":
        return "url", "url"
    if ioc.kind == "hash":
        return "file", "file"
    raise ProviderError(f"OTX no consulta IOC de tipo {ioc.kind}")


def _retry_after(value: str | None) -> float | None:
    try:
        return float(value) if value is not None else None
    except ValueError:  # también puede venir como fecha HTTP; se usa la espera propia
        return None


class OtxProvider:
    name = "otx"
    kinds = frozenset({"ip", "domain", "url", "hash"})
    # OTX no documenta cuota; los 429 se reintentan respetando Retry-After.
    per_minute: int | None = None
    per_day: int | None = None
    ttl_s = 24 * 3600

    def __init__(self, api_key: str | None = None, timeout_s: float = 20, get: Get = _urllib_get):
        self._api_key = api_key or None
        self.timeout_s = timeout_s
        self._get = get

    @classmethod
    def from_env(cls) -> "OtxProvider":
        return cls(api_key=os.environ.get("OTX_API_KEY"))

    def __repr__(self) -> str:
        return f"OtxProvider(api_key={'***' if self._api_key else None})"

    def lookup(self, ioc: Ioc) -> ProviderVerdict:
        api_type, web_type = _paths(ioc)
        value = quote(ioc.value, safe="")
        headers = {"Accept": "application/json", "User-Agent": "soc-agent"}
        if self._api_key:
            headers["X-OTX-API-KEY"] = self._api_key
        status, retry_after, body = self._get(
            f"{BASE}/api/v1/indicators/{api_type}/{value}/general", headers, self.timeout_s
        )
        reference = f"{BASE}/indicator/{web_type}/{value}"

        def verdict(v: IntelVerdict, **fields: Any) -> ProviderVerdict:
            return ProviderVerdict(
                provider=self.name,
                ioc_kind=ioc.kind,
                ioc_value=ioc.value,
                verdict=v,
                reference=reference,
                requested_at=datetime.now(UTC),
                **fields,
            )

        if status == 404:
            return verdict(IntelVerdict.UNKNOWN, raw={"status": 404})
        if status == 429 or status >= 500:
            raise ProviderError(f"OTX respondió {status}", True, _retry_after(retry_after))
        if status in (401, 403):
            raise ProviderError("OTX rechazó la clave (OTX_API_KEY)")
        if status != 200:
            raise ProviderError(f"OTX respondió {status} para {ioc.kind}")
        try:
            data = json.loads(body)
            pulse_info = data.get("pulse_info") or {}
            count = int(pulse_info.get("count") or 0)
            validation = [v for v in data.get("validation") or [] if isinstance(v, dict)]
            false_positive = data.get("false_positive") or []
            pulses = [p for p in pulse_info.get("pulses") or [] if isinstance(p, dict)]
        except (ValueError, TypeError, AttributeError):
            raise ProviderError("OTX devolvió una respuesta que no es el JSON esperado") from None

        whitelisted = any(v.get("source") == "whitelist" for v in validation)
        if whitelisted or false_positive:
            result = IntelVerdict.CLEAN
        elif count > 0:
            result = IntelVerdict.SUSPICIOUS
        else:
            result = IntelVerdict.UNKNOWN
        raw = {
            "pulse_count": count,
            "pulses": [
                {k: p.get(k) for k in ("id", "name", "created", "modified", "tags", "adversary")}
                for p in pulses[:MAX_PULSES]
            ],
            "validation": validation[:20],
            "false_positive": false_positive[:20] if isinstance(false_positive, list) else [],
            "reputation": data.get("reputation"),
        }
        return verdict(result, detections=count, raw=json.loads(json.dumps(raw, default=str)))
