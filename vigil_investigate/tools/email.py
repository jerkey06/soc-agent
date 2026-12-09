"""Análisis local de cabeceras y MIME sin abrir enlaces ni adjuntos."""

import hashlib
import re
from collections import Counter
from collections.abc import Callable, Iterator
from email import policy
from email.errors import (
    HeaderParseError,
    InvalidBase64CharactersDefect,
    InvalidBase64LengthDefect,
    InvalidBase64PaddingDefect,
    MessageError,
)
from email.header import decode_header
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from typing import BinaryIO, Literal

from pydantic import BaseModel, ConfigDict, Field

from vigil_investigate.tools.contract import ToolContext, ToolOutput, ToolSpec
from vigil_investigate.tools.ioc import find_iocs

MAX_MESSAGE_BYTES = 10 * 1024 * 1024
MAX_PARTS = 128
MAX_TEXT_BYTES = 256 * 1024
MAX_HEADERS = 100
MAX_HEADER = 4096
MAX_URLS = 100
MAX_URL = 2048
_MAX_AUTH = 100
_MAX_REFS = 5
_HEADERS = frozenset(
    {
        "from",
        "sender",
        "reply-to",
        "return-path",
        "to",
        "cc",
        "subject",
        "date",
        "message-id",
        "received",
        "authentication-results",
        "received-spf",
        "dkim-signature",
        "mime-version",
        "content-type",
    }
)
_ENVELOPE = frozenset({"from", "to", "subject", "message-id", "received"})
_ADDRESS_HEADERS = frozenset({"sender", "reply-to", "return-path"})
_RAW_HEADERS = _ADDRESS_HEADERS | {"from", "authentication-results", "received-spf"}
_TRANSFER_ENCODINGS = frozenset({"7bit", "8bit", "binary", "quoted-printable", "base64"})
_BAD_BASE64 = (InvalidBase64CharactersDefect, InvalidBase64LengthDefect, InvalidBase64PaddingDefect)
_METHOD_RESULT = re.compile(
    r"^\s*(spf|dkim|dmarc)(?:/\d+)?\s*=\s*([a-z][a-z0-9_-]{0,31})(?=\s|$)", re.IGNORECASE
)
_SPF_RESULT = re.compile(
    r"^\s*(none|neutral|pass|fail|softfail|temperror|permerror)\b", re.IGNORECASE
)
_CONTROLS = re.compile(r"[\x00-\x1f\x7f]")


class EmailIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_id: str = Field(min_length=1, max_length=64)


class Header(BaseModel):
    name: str
    value: str
    source_ref: str
    truncated: bool = False


class AuthClaim(BaseModel):
    method: str
    result: str
    source_ref: str


class SenderMismatch(BaseModel):
    from_domain: str
    compared_domain: str
    source_refs: list[str]


class UrlRef(BaseModel):
    value: str
    source_refs: list[str]


class Attachment(BaseModel):
    source_ref: str
    filename: str | None
    media_type: str
    size_bytes: int | None = None
    sha256: str | None = None
    hash_basis: Literal["decoded", "serialized_mime"] | None = None


class EmailAnalysis(BaseModel):
    artifact_id: str | None
    headers: list[Header]
    authentication_claims: list[AuthClaim]
    authentication_verified: Literal[False] = False
    sender_mismatches: list[SenderMismatch]
    urls: list[UrlRef]
    attachments: list[Attachment]
    limitations: list[str]


class EmailResult(ToolOutput):
    data: EmailAnalysis | None = None


def _clean(text: str) -> str:
    return _CONTROLS.sub(" ", text).encode("utf-8", "replace").decode().strip()


def _decode(value: bytes, charset: str | None) -> str:
    try:
        return value.decode(charset or "utf-8", errors="replace")
    except (LookupError, UnicodeError):
        return value.decode("utf-8", errors="replace")


def _header_text(raw: str) -> str:
    try:
        words = decode_header(raw)
    except HeaderParseError:
        return _clean(raw)
    return _clean(
        "".join(
            _decode(word, charset) if isinstance(word, bytes) else word for word, charset in words
        )
    )


def _clauses(value: str) -> Iterator[str]:
    """Divide Authentication-Results fuera de comentarios y cadenas entre comillas."""
    current: list[str] = []
    depth = 0
    quoted = escaped = False
    for char in value:
        if escaped:
            if quoted:
                current.append(char)
            escaped = False
        elif char == "\\" and (quoted or depth):
            escaped = True
        elif quoted:
            current.append(char)
            quoted = char != '"'
        elif char == "(":
            if not depth:
                current.append(" ")
            depth += 1
        elif depth:
            if char == ")":
                depth -= 1
        elif char == '"':
            quoted = True
            current.append(char)
        elif char == ";":
            yield "".join(current)
            current.clear()
        else:
            current.append(char)
    if not depth and not quoted:
        yield "".join(current)


def _auth_claims(headers: list[Header], limits: set[str]) -> list[AuthClaim]:
    claims = []
    for header in headers:
        if header.truncated:
            continue
        if header.name == "received-spf":
            match = _SPF_RESULT.match(header.value)
            methods = [] if match is None else [("spf", match[1])]
        elif header.name == "authentication-results":
            clauses = _clauses(header.value)
            next(clauses, None)  # authserv-id, no es un resultado
            methods = [
                match.groups() for clause in clauses if (match := _METHOD_RESULT.match(clause))
            ]
        else:
            continue
        for method, value in methods:
            if len(claims) == _MAX_AUTH:
                limits.add("Resultados declarados de autenticación recortados")
                return claims
            claims.append(
                AuthClaim(method=method.lower(), result=value.lower(), source_ref=header.source_ref)
            )
    return claims


def _domains(value: str) -> set[str]:
    return {
        address.rsplit("@", 1)[1].casefold().rstrip(".")
        for _, address in getaddresses([value])
        if "@" in address and address.rsplit("@", 1)[1].strip(".")
    }


def _sender_mismatches(headers: list[Header], limits: set[str]) -> list[SenderMismatch]:
    senders = [h for h in headers if h.name == "from"]
    if len(senders) > 1:
        limits.add("Hay varias cabeceras From; el dominio de origen es ambiguo")
    if len(senders) != 1 or senders[0].truncated:
        return []
    domains = _domains(senders[0].value)
    if len(domains) != 1:
        return []
    (domain,) = domains
    mismatches = []
    for header in headers:
        if header.name not in _ADDRESS_HEADERS or header.truncated:
            continue
        for other in sorted(_domains(header.value) - domains):
            if len(mismatches) == MAX_HEADERS:
                limits.add("Discrepancias de remitente recortadas por cantidad")
                return mismatches
            mismatches.append(
                SenderMismatch(
                    from_domain=domain,
                    compared_domain=other,
                    source_refs=[senders[0].source_ref, header.source_ref],
                )
            )
    return mismatches


class _HtmlLinks(HTMLParser):
    def __init__(self, collect: Callable[[str], None]) -> None:
        super().__init__()
        self._collect = collect

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name in {"href", "src", "action", "formaction", "poster"} and value:
                self._collect(value)

    def handle_data(self, data: str) -> None:
        self._collect(data)


def _payload(part: EmailMessage) -> tuple[bytes | None, Literal["decoded", "serialized_mime"]]:
    encoding = str(part.get("Content-Transfer-Encoding", "7bit")).strip().lower()
    if encoding not in _TRANSFER_ENCODINGS:
        return None, "decoded"
    if part.is_multipart():
        # El árbol de email no conserva los bytes originales de un mensaje adjunto.
        if encoding in {"7bit", "8bit", "binary"}:
            return part.as_bytes(policy=policy.SMTP), "serialized_mime"
        return None, "serialized_mime"
    data = part.get_payload(decode=True)
    if any(isinstance(defect, _BAD_BASE64) for defect in part.defects):
        return None, "decoded"
    return data, "decoded"


def _leaves(
    part: EmailMessage, ref: str, limits: set[str]
) -> Iterator[tuple[EmailMessage, str, bool]]:
    limits.update(
        f"MIME con avisos de formato ({type(defect).__name__})" for defect in part.defects
    )
    attachment = part.get_content_disposition() == "attachment" or part.get_filename() is not None
    if part.get_content_maintype() == "multipart" and not attachment:
        for number, child in enumerate(part.iter_parts(), 1):
            yield from _leaves(child, f"{ref}.{number}", limits)
    else:
        yield part, ref, attachment or part.get_content_type() not in {"text/plain", "text/html"}


def _content(message: EmailMessage, limits: set[str]) -> tuple[list[UrlRef], list[Attachment]]:
    links: dict[str, UrlRef] = {}
    attachments = []

    def collect(text: str) -> None:
        for kind, url in find_iocs(_clean(text)):
            if kind != "url":
                continue
            if len(url) > MAX_URL or (len(links) >= MAX_URLS and url not in links):
                limits.add("URLs recortadas por longitud o cantidad")
                continue
            if url not in links:
                links[url] = UrlRef(value=url, source_refs=[])
            item = links[url]
            if ref not in item.source_refs and len(item.source_refs) < _MAX_REFS:
                item.source_refs.append(ref)

    for number, (part, ref, attached) in enumerate(_leaves(message, "mime:1", limits), 1):
        if number > MAX_PARTS:
            limits.add("Se alcanzó el límite de partes MIME")
            break
        data, basis = _payload(part)
        if data is None:
            limits.add("Hay partes MIME sin contenido decodificable")
        if attached:
            if data is not None and basis == "serialized_mime":
                limits.add("Los hashes de MIME reserializado no representan los bytes originales")
            filename = part.get_filename()
            attachments.append(
                Attachment(
                    source_ref=ref,
                    filename=_clean(filename)[:256] if filename else None,
                    media_type=_clean(part.get_content_type())[:256],
                    size_bytes=len(data) if data is not None else None,
                    sha256=hashlib.sha256(data).hexdigest() if data is not None else None,
                    hash_basis=basis if data is not None else None,
                )
            )
        elif data is not None:
            if len(data) > MAX_TEXT_BYTES:
                limits.add("Texto MIME recortado por tamaño")
            text = _decode(data[:MAX_TEXT_BYTES], part.get_content_charset())
            if part.get_content_type() == "text/html":
                parser = _HtmlLinks(collect)
                parser.feed(text)
                parser.close()
            else:
                collect(text)
    return list(links.values()), attachments


def _analyze(raw: bytes, artifact_id: str | None) -> EmailAnalysis | None:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    if not _ENVELOPE.intersection(name.lower() for name, _ in message.raw_items()):
        return None

    limits: set[str] = set()
    counters: Counter[str] = Counter()
    headers = []
    for name, value in message.raw_items():
        name = name.lower()
        if name not in _HEADERS:
            continue
        if len(headers) == MAX_HEADERS:
            limits.add("Se alcanzó el límite de cabeceras")
            break
        counters[name] += 1
        truncated = len(value) > MAX_HEADER
        if truncated:
            limits.add("Valores de cabeceras recortados por longitud")
        raw_value = _decode(value[:MAX_HEADER].encode("utf-8", "surrogateescape"), "utf-8")
        text = _clean(raw_value) if name in _RAW_HEADERS else _header_text(raw_value)
        headers.append(
            Header(
                name=name,
                value=text,
                source_ref=f"header:{name}:{counters[name]}",
                truncated=truncated,
            )
        )

    claims = _auth_claims(headers, limits)
    mismatches = _sender_mismatches(headers, limits)
    urls, attachments = _content(message, limits)
    return EmailAnalysis(
        artifact_id=artifact_id,
        headers=headers,
        authentication_claims=claims,
        sender_mismatches=mismatches,
        urls=urls,
        attachments=attachments,
        limitations=sorted(limits),
    )


def analyze_stream(stream: BinaryIO, *, artifact_id: str | None = None) -> EmailResult:
    raw = stream.read(MAX_MESSAGE_BYTES + 1)
    if len(raw) > MAX_MESSAGE_BYTES:
        return EmailResult(status="error", limitations=["El correo supera el límite de 10 MiB"])
    try:
        data = _analyze(raw, artifact_id)
    except (MessageError, ValueError, RecursionError, IndexError):
        return EmailResult(
            status="error", limitations=["Estructura de correo o MIME no compatible"]
        )
    if data is None:
        return EmailResult(status="error", limitations=["No se reconocieron cabeceras de correo"])
    return EmailResult(
        status="partial" if data.limitations else "ok",
        data=data,
        summary={
            "artifact_id": data.artifact_id,
            "authentication_claims": len(data.authentication_claims),
            "authentication_verified": False,
            "declared_dmarc_failures": sum(
                claim.method == "dmarc" and claim.result == "fail"
                for claim in data.authentication_claims
            ),
            "sender_mismatches": len(data.sender_mismatches),
            "urls": len(data.urls),
            "attachments": len(data.attachments),
        },
        limitations=["SPF, DKIM y DMARC son datos declarados en el correo"] + data.limitations,
    )


def analyze(args: EmailIn, ctx: ToolContext) -> ToolOutput:
    with ctx.open_artifact(args.artifact_id) as stream:
        return analyze_stream(stream, artifact_id=args.artifact_id)


SPEC = ToolSpec(
    name="email.analyze",
    version="1",
    description=(
        "Lee un .eml del caso. Guarda cabeceras, resultados SPF/DKIM/DMARC declarados, "
        "discrepancias de dominios, URLs y hashes de adjuntos como evidencia local."
    ),
    permission="read",
    input_model=EmailIn,
    output_model=EmailAnalysis,
    timeout_s=30,
)
