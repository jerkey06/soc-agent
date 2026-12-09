"""Extractor de IOC (H3-01): IP, dominio, URL, hash y correo.

Fuentes: el texto de un artefacto del caso (línea a línea) o, sin artifact_id, los campos
normalizados de sus eventos (IP de origen y destino, host). Cada IOC lleva un ID estable
(IOC-<sha256 de tipo:valor>), cuántas veces aparece y punteros a dónde: así intel.lookup
(H3-02) recibe IDs ya extraídos y no texto libre.

Acepta valores desactivados (hxxp://, [.], [@]) y los devuelve activos: el informe los
vuelve a desactivar al exportar. No resuelve nombres ni abre URLs.
"""

import hashlib
import re
from collections.abc import Iterator
from ipaddress import ip_address
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from soc_agent.tools.artifact import HEAD, _detect
from soc_agent.tools.contract import ToolContext, ToolOutput, ToolSpec
from soc_agent.tools.logs.query import QueryIn

IocKind = Literal["ip", "domain", "url", "hash", "email"]

MAX_BYTES = 64 * 1024 * 1024  # texto analizado por artefacto
MAX_LINE = 64 * 1024  # una línea más larga se analiza solo hasta aquí
MAX_EVENTS = 100_000
MAX_IOCS = 10_000
MAX_REFS = 5  # punteros guardados por IOC

# Extensiones de archivo que también son TLD válidos o lo parecen: "svchost.exe" no es un
# dominio. shortcut: lista fija; .zip y .mov son TLD reales y se pierden, se revisa con H3-02.
_FILE_EXT = frozenset(
    "exe dll sys bat cmd ps1 psm1 vbs js jar msi lnk scr cpl log txt csv json xml yml yaml "  # noqa: SIM905
    "ini cfg conf evtx pcap pcapng eml zip rar gz tar tgz 7z py sh pl rb php html htm css "
    "png jpg jpeg gif svg pdf doc docx xls xlsx ppt pptx tmp bak dat db sqlite service "
    "socket timer mount target local lan internal localdomain arpa".split()
)
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = rf"(?:{_LABEL}\.)+[a-z]{{2,63}}"
_PATTERNS = re.compile(
    rf"""
    (?P<url>\b(?:https?|ftp)://[^\s<>"'`\\]+)
  | (?P<email>\b[\w.+%-]{{1,64}}@{_DOMAIN}\b)
  | (?P<hash>(?<![0-9a-f])(?:[0-9a-f]{{128}}|[0-9a-f]{{64}}|[0-9a-f]{{40}}|[0-9a-f]{{32}})(?![0-9a-f]))
  | (?P<ipv4>(?<![\d.])(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?![\d.]|\.\d))
  | (?P<ipv6>(?<![0-9a-f:])(?:[0-9a-f]{{0,4}}:){{2,7}}[0-9a-f]{{0,4}}(?![0-9a-f:]))
  | (?P<domain>(?<![\w.@/-]){_DOMAIN}(?![\w-]|\.\w))
    """,
    re.IGNORECASE | re.VERBOSE,
)
_REFANG = [
    (re.compile(r"\bhxxp(s?)://", re.IGNORECASE), r"http\1://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.IGNORECASE), "."),
    (re.compile(r"\[@\]|\[at\]", re.IGNORECASE), "@"),
    (re.compile(r"\[:\]//"), "://"),
]
_TRAILING = ".,;:!?)]}>'\""


class IocIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_id: str | None = Field(default=None, min_length=1, max_length=64)


class Ioc(BaseModel):
    id: str
    kind: IocKind
    value: str
    non_public: bool = False  # IP privada, reservada o de documentación: nunca se consulta fuera
    count: int
    refs: list[str]  # "ART-1:line:12" o "ART-1:record:4567"


class IocList(BaseModel):
    source: str  # artifact_id o "events"
    iocs: list[Ioc]
    truncated: bool


def ioc_id(kind: str, value: str) -> str:
    return "IOC-" + hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()[:16]


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def find_iocs(text: str) -> Iterator[tuple[IocKind, str]]:
    """(tipo, valor normalizado) de cada IOC del texto, en orden de aparición."""
    for m in _PATTERNS.finditer(refang(text)):
        kind, raw = m.lastgroup, m[0]
        if kind == "url":
            raw = raw.rstrip(_TRAILING)
            try:
                url = urlsplit(raw)
                host, port = url.hostname, url.port
            except ValueError:
                continue
            if not host:
                continue
            # Sin usuario ni contraseña: un IOC no debe llevar credenciales a la evidencia.
            netloc = f"[{host}]" if ":" in host else host
            netloc += f":{port}" if port is not None else ""
            yield "url", url._replace(scheme=url.scheme.lower(), netloc=netloc).geturl()
            if (found := _host(host)) is not None:
                yield found
        elif kind == "email":
            value = raw.lower()
            if not _file_like(value.rsplit("@", 1)[1]):
                yield "email", value
        elif kind == "hash":
            yield "hash", raw.lower()
        elif kind in ("ipv4", "ipv6"):
            if (found := _ip(raw)) is not None:
                yield found
        elif kind == "domain" and not _file_like(raw):
            yield "domain", raw.lower().rstrip(".")


def _ip(raw: str) -> tuple[IocKind, str] | None:
    try:
        ip = ip_address(raw)
    except ValueError:
        return None
    if ip.is_unspecified:
        return None
    return "ip", str(ip)


def _host(host: str) -> tuple[IocKind, str] | None:
    """El host de una URL o de un evento: IP o dominio."""
    host = host.strip("[]").rstrip(".").lower()
    if (found := _ip(host)) is not None:
        return found
    if re.fullmatch(_DOMAIN, host, re.IGNORECASE) and not _file_like(host):
        return "domain", host
    return None


def _file_like(domain: str) -> bool:
    return domain.rsplit(".", 1)[-1].lower() in _FILE_EXT


def _non_public(kind: str, value: str) -> bool:
    return kind == "ip" and not ip_address(value).is_global


class _Collector:
    def __init__(self) -> None:
        self.found: dict[tuple[str, str], Ioc] = {}
        self.truncated = False

    def add(self, kind: IocKind, value: str, ref: str) -> None:
        key = (kind, value)
        item = self.found.get(key)
        if item is None:
            if len(self.found) >= MAX_IOCS:
                self.truncated = True
                return
            item = self.found[key] = Ioc(
                id=ioc_id(kind, value),
                kind=kind,
                value=value,
                non_public=_non_public(kind, value),
                count=0,
                refs=[],
            )
        item.count += 1
        if len(item.refs) < MAX_REFS and ref not in item.refs:
            item.refs.append(ref)


def _from_artifact(artifact_id: str, ctx: ToolContext, found: _Collector) -> list[str]:
    limitations = []
    with ctx.open_artifact(artifact_id) as f:
        kind, _, _ = _detect(f.read(HEAD))
        if kind not in ("text", "json", "email"):
            return [
                f"{artifact_id} es {kind}: no se extrajeron IOC de su contenido binario; "
                + "ingiérelo y extrae de los eventos (sin artifact_id)"
            ]
        f.seek(0)
        scanned = 0
        for number, line in enumerate(f, 1):
            if scanned >= MAX_BYTES:
                limitations.append(
                    f"Solo se analizaron los primeros {MAX_BYTES} bytes de {artifact_id}"
                )
                found.truncated = True
                break
            scanned += len(line)
            if len(line) > MAX_LINE:
                limitations.append(
                    f"{artifact_id} línea {number}: solo se analizaron {MAX_LINE} bytes"
                )
            text = line[:MAX_LINE].decode("utf-8", "replace")
            for ioc_kind, value in find_iocs(text):
                found.add(ioc_kind, value, f"{artifact_id}:line:{number}")
    return limitations[:20]


def _from_events(ctx: ToolContext, found: _Collector) -> list[str]:
    args, seen = QueryIn(limit=100), 0
    while True:
        page = ctx.query_logs(args)
        for e in page.events:
            ref = f"{e.artifact_id}:{e.source_ref}"
            for ip in (e.src_ip, e.dst_ip):
                if ip is not None and not ip.is_unspecified:
                    found.add("ip", str(ip), ref)
            if e.host and (host := _host(e.host)) is not None and host[0] == "domain":
                found.add(*host, ref)
        seen += len(page.events)
        if page.next_cursor is None:
            return []
        if seen >= MAX_EVENTS:
            found.truncated = True
            return [f"Solo se analizaron los primeros {MAX_EVENTS} eventos del caso"]
        args = QueryIn(limit=100, cursor=page.next_cursor)


def extract(args: IocIn, ctx: ToolContext) -> ToolOutput:
    found = _Collector()
    if args.artifact_id is not None:
        limitations = _from_artifact(args.artifact_id, ctx, found)
    else:
        limitations = _from_events(ctx, found)
    iocs = sorted(found.found.values(), key=lambda i: (i.kind, -i.count, i.value))
    if found.truncated and len(found.found) >= MAX_IOCS:
        limitations.append(f"Se alcanzó el máximo de {MAX_IOCS} IOC distintos; hay más")
    data = IocList(source=args.artifact_id or "events", iocs=iocs, truncated=found.truncated)
    counts: dict[str, int] = {}
    for item in iocs:
        counts[item.kind] = counts.get(item.kind, 0) + 1
    top = sorted(iocs, key=lambda i: (i.non_public, -i.count))[:10]
    return ToolOutput(
        status=("partial" if found.truncated else "ok") if iocs else "no_results",
        data=data,
        summary={
            "total": len(iocs),
            "by_kind": counts,
            "top": [
                {
                    "id": i.id,
                    "kind": i.kind,
                    "value": i.value[:120],
                    "count": i.count,
                    "non_public": i.non_public,
                }
                for i in top
            ],
        },
        limitations=limitations,
    )


SPEC = ToolSpec(
    name="ioc.extract",
    version="1",
    description=(
        "Extrae IOC (IP, dominio, URL, hash, correo) de un artefacto de texto del caso o, sin "
        "artifact_id, de las IP y hosts de los eventos ya ingeridos. Devuelve IDs de IOC, "
        "conteos y punteros al origen. non_public=true marca IP privadas, reservadas o de documentación."
    ),
    permission="read",
    input_model=IocIn,
    output_model=IocList,
    timeout_s=120,
)
