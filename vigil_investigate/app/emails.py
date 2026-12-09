"""Análisis local de un correo fuera de un caso."""

from pathlib import Path

from vigil_investigate.pcap.queue import open_regular
from vigil_investigate.tools import email


def analyze(path: Path) -> email.EmailResult:
    with open_regular(path.expanduser().resolve(strict=True)) as source:
        return email.analyze_stream(source)
