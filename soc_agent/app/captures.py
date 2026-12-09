"""Envía una captura al ejecutor aislado y devuelve su análisis local."""

import os
import time
from pathlib import Path

from soc_agent.pcap.queue import (
    MAX_CAPTURE_BYTES,
    CaptureResult,
    CaptureStatus,
    PcapQueue,
    open_regular,
)

WAIT_SECONDS = 330
_POLL_SECONDS = 0.25


def analyze(path: Path) -> CaptureResult:
    queue = PcapQueue()
    with open_regular(path.expanduser().resolve(strict=True)) as source:
        if os.fstat(source.fileno()).st_size > MAX_CAPTURE_BYTES:
            return CaptureResult(CaptureStatus.TOO_LARGE)
        if not (queue.inbox.is_dir() and queue.outbox.is_dir()):
            raise RuntimeError("Cola de capturas inaccesible. Inicia el perfil pcap de Compose.")
        job_id = queue.submit(source)

    try:
        deadline = time.monotonic() + WAIT_SECONDS
        while (result := queue.result(job_id)) is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    "Venció la espera del análisis. Comprueba el ejecutor de TShark."
                )
            time.sleep(min(_POLL_SECONDS, remaining))
        if result.status == CaptureStatus.OK and result.analysis is None:
            raise RuntimeError(
                "El ejecutor devolvió solo el conteo. Reconstruye la imagen de TShark."
            )
        return result
    finally:
        queue.discard(job_id)
