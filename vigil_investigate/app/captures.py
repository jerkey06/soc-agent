"""Envía una captura al ejecutor aislado y devuelve su análisis local."""

from pathlib import Path

from vigil_investigate.pcap.queue import CaptureResult, PcapQueue, open_regular

WAIT_SECONDS = 330


def analyze(path: Path) -> CaptureResult:
    with open_regular(path.expanduser().resolve(strict=True)) as source:
        return PcapQueue().analyze(source, wait_seconds=WAIT_SECONDS)
