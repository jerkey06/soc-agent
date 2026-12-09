"""Conector de VirusTotal (H3-04), opcional y desactivado por defecto.

Solo se activa si el usuario pone su propia clave en VIRUSTOTAL_API_KEY. La API pública
permite 4 peticiones por minuto y 500 al día, y sus términos prohíben el uso en productos
comerciales y en flujos de negocio que no aporten archivos nuevos (diseño técnico §5.4).
Quien la active en un SOC corporativo es responsable de cumplirlos.

API v3: GET /api/v3/{ip_addresses|domains|urls|files}/{id} con la clave en x-apikey. Solo
se consultan IOC; nunca se suben archivos ni URL para analizar.

Veredicto a partir de last_analysis_stats (motores que analizaron el IOC):
- al menos MALICIOUS_MIN motores "malicious" → MALICIOUS;
- algún "malicious" o "suspicious" → SUSPICIOUS (un solo motor suele ser falso positivo);
- analizado y ninguno lo marca → CLEAN;
- sin análisis o 404 → UNKNOWN.
"""

import base64
import json
import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from vigil_investigate.branding import NAME
from vigil_investigate.domain.intel import IntelVerdict, ProviderVerdict
from vigil_investigate.tools.intel import Get, ProviderError, http_get, retry_after
from vigil_investigate.tools.ioc import Ioc

BASE = "https://www.virustotal.com"
MALICIOUS_MIN = 3
_COLLECTION = {"ip": "ip_addresses", "domain": "domains", "url": "urls", "hash": "files"}
_GUI = {"ip": "ip-address", "domain": "domain", "hash": "file"}
_STATS = ("malicious", "suspicious", "harmless", "undetected", "timeout")


def _object_id(ioc: Ioc) -> str:
    if ioc.kind == "url":  # identificador de URL: base64 url-safe sin relleno
        return base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
    return quote(ioc.value, safe="")


class VirusTotalProvider:
    name = "virustotal"
    kinds = frozenset({"ip", "domain", "url", "hash"})
    per_minute: int | None = 4  # API pública
    per_day: int | None = 500
    ttl_s = 24 * 3600

    def __init__(self, api_key: str, timeout_s: float = 20, get: Get = http_get) -> None:
        if not api_key:
            raise ValueError("VirusTotal necesita la clave propia del usuario")
        self._api_key = api_key
        self.timeout_s = timeout_s
        self._get = get

    @classmethod
    def from_env(cls) -> "VirusTotalProvider | None":
        """None salvo que el usuario haya puesto su clave: desactivado por defecto."""
        key = os.environ.get("VIRUSTOTAL_API_KEY")
        if not key:
            return None
        provider = cls(key)
        # Una cuenta premium puede subir las cuotas; sin definir, las de la API pública.
        for attr, env in (
            ("per_minute", "VIRUSTOTAL_PER_MINUTE"),
            ("per_day", "VIRUSTOTAL_PER_DAY"),
        ):
            if value := os.environ.get(env):
                setattr(provider, attr, int(value))
        return provider

    def __repr__(self) -> str:
        return "VirusTotalProvider(api_key=***)"

    def lookup(self, ioc: Ioc) -> ProviderVerdict:
        if ioc.kind not in self.kinds:
            raise ProviderError(f"VirusTotal no consulta IOC de tipo {ioc.kind}")
        status, wait, body = self._get(
            f"{BASE}/api/v3/{_COLLECTION[ioc.kind]}/{_object_id(ioc)}",
            {"Accept": "application/json", "User-Agent": NAME, "x-apikey": self._api_key},
            self.timeout_s,
        )
        gui = _GUI.get(ioc.kind)
        value = quote(ioc.value, safe="")
        reference = f"{BASE}/gui/{gui}/{value}" if gui else f"{BASE}/gui/search/{value}"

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

        if status == 404:  # NotFoundError: VirusTotal no tiene el IOC
            return verdict(IntelVerdict.UNKNOWN, raw={"status": 404})
        if status == 429:  # QuotaExceededError (minuto o día)
            raise ProviderError("VirusTotal: cuota agotada", True, retry_after(wait))
        if status >= 500:
            raise ProviderError(f"VirusTotal respondió {status}", True, retry_after(wait))
        if status in (401, 403):
            raise ProviderError(f"VirusTotal rechazó la clave (VIRUSTOTAL_API_KEY): {_code(body)}")
        if status != 200:
            raise ProviderError(f"VirusTotal respondió {status}: {_code(body)}")
        try:
            attributes = json.loads(body)["data"]["attributes"]
            raw_stats = attributes.get("last_analysis_stats") or {}
            stats = {k: int(raw_stats.get(k) or 0) for k in _STATS}
        except (ValueError, TypeError, KeyError, AttributeError):
            raise ProviderError(
                "VirusTotal devolvió una respuesta que no es el JSON esperado"
            ) from None

        total = sum(stats.values())
        if stats["malicious"] >= MALICIOUS_MIN:
            result = IntelVerdict.MALICIOUS
        elif stats["malicious"] or stats["suspicious"]:
            result = IntelVerdict.SUSPICIOUS
        elif total:
            result = IntelVerdict.CLEAN
        else:
            result = IntelVerdict.UNKNOWN
        raw = {
            "last_analysis_stats": stats,
            "last_analysis_date": attributes.get("last_analysis_date"),
            "reputation": attributes.get("reputation"),
            "tags": (attributes.get("tags") or [])[:20],
        }
        return verdict(
            result,
            detections=stats["malicious"],
            total=total,
            raw=json.loads(json.dumps(raw, default=str)),
        )


def _code(body: bytes) -> str:
    """El código de error de VirusTotal ({"error": {"code": …}}), sin el cuerpo entero."""
    try:
        return str(json.loads(body)["error"]["code"])[:100]
    except (ValueError, TypeError, KeyError):
        return "sin detalle"
