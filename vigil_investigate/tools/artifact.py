"""artifact.describe: hash, tamaño y tipo de un artefacto del caso (H1-09).

El tipo se deduce de la firma de los primeros bytes, nunca del nombre ni de la extensión,
que vienen de fuera. No interpreta el contenido.
"""

import codecs
import hashlib
import re

from pydantic import BaseModel, ConfigDict

from vigil_investigate.tools.contract import ToolContext, ToolOutput, ToolSpec

HEAD = 4096
CHUNK = 1024 * 1024

_MAGIC = [
    (b"ElfFile\x00", "windows_evtx", "application/x-ms-evtx"),
    (b"\x0a\x0d\x0d\x0a", "pcapng", "application/x-pcapng"),
    (b"\xd4\xc3\xb2\xa1", "pcap", "application/vnd.tcpdump.pcap"),
    (b"\xa1\xb2\xc3\xd4", "pcap", "application/vnd.tcpdump.pcap"),
    (b"\x4d\x3c\xb2\xa1", "pcap", "application/vnd.tcpdump.pcap"),  # nanosegundos
    (b"\xa1\xb2\x3c\x4d", "pcap", "application/vnd.tcpdump.pcap"),
    (b"\x1f\x8b", "gzip", "application/gzip"),
    (b"PK\x03\x04", "zip", "application/zip"),
]
_EMAIL_HEADER = re.compile(
    r"^(Received|Return-Path|Delivered-To|Message-ID|MIME-Version|From|To|Subject):",
    re.IGNORECASE | re.MULTILINE,
)


class DescribeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifact_id: str


class ArtifactDescription(BaseModel):
    artifact_id: str
    sha256: str
    size_bytes: int
    detected_type: str
    media_type: str


def _detect(head: bytes) -> tuple[str, str, bool]:
    """(tipo, media type, si es una deducción heurística)."""
    for magic, kind, media in _MAGIC:
        if head.startswith(magic):
            return kind, media, False
    try:
        text = codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
    except UnicodeDecodeError:
        return "binary", "application/octet-stream", False
    if not head:
        return "empty", "application/octet-stream", False
    stripped = text.lstrip("﻿ \t\r\n")
    if stripped[:1] in ("{", "["):
        return "json", "application/json", True
    if len(_EMAIL_HEADER.findall(text)) >= 2:
        return "email", "message/rfc822", True
    return "text", "text/plain", True


def describe(args: DescribeIn, ctx: ToolContext) -> ToolOutput:
    digest, size = hashlib.sha256(), 0
    with ctx.open_artifact(args.artifact_id) as f:
        head = f.read(HEAD)
        chunk = head
        while chunk:
            digest.update(chunk)
            size += len(chunk)
            chunk = f.read(CHUNK)
    kind, media, heuristic = _detect(head)
    result = ArtifactDescription(
        artifact_id=args.artifact_id,
        sha256=digest.hexdigest(),
        size_bytes=size,
        detected_type=kind,
        media_type=media,
    )
    limitations = []
    if heuristic:
        limitations.append("Tipo de texto deducido por heurística de los primeros 4 KiB")
    if kind in ("gzip", "zip"):
        limitations.append("Archivo comprimido: no se descomprimió ni se inspeccionó su contenido")
    return ToolOutput(
        status="ok", data=result, summary=result.model_dump(), limitations=limitations
    )


SPEC = ToolSpec(
    name="artifact.describe",
    version="1",
    description=(
        "Calcula el SHA-256, el tamaño y el tipo (por firma de bytes) de un artefacto del "
        "caso. No interpreta el contenido."
    ),
    permission="read",
    input_model=DescribeIn,
    output_model=ArtifactDescription,
    timeout_s=60,
)
