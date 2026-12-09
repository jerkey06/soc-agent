"""Análisis local de un correo fuera de un caso."""

from pathlib import Path

from soc_agent.pcap.queue import open_regular
from soc_agent.tools import email


def analyze(path: Path) -> email.EmailResult:
    with open_regular(path.expanduser().resolve(strict=True)) as source:
        return email.analyze_stream(source)
