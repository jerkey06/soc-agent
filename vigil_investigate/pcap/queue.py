"""Cola de capturas entre la aplicación y el ejecutor aislado."""

import json
import os
import re
import stat
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

from vigil_investigate.pcap.models import MAX_PACKETS, CaptureAnalysis

MAX_CAPTURE_BYTES = 500_000_000
MAX_RESULT_BYTES = 1_048_576
QUEUE_ROOT = Path("/home/vigil/pcap")
_JOB_ID = re.compile(r"[0-9]{20}-[0-9a-f]{32}")
_CHUNK = 1024 * 1024
_POLL_SECONDS = 0.25


class CaptureStatus(StrEnum):
    OK = "ok"
    INVALID_CAPTURE = "invalid_capture"
    TOO_LARGE = "too_large"
    PACKET_LIMIT = "packet_limit"
    OUTPUT_LIMIT = "output_limit"
    TIMEOUT = "timeout"
    FAILED = "failed"


@dataclass(frozen=True)
class CaptureResult:
    status: CaptureStatus
    packets: int | None = None
    analysis: CaptureAnalysis | None = None

    def document(self) -> dict:
        payload = {"status": self.status, "packets": self.packets}
        if self.analysis is not None:
            payload["analysis"] = self.analysis.model_dump(mode="json")
        return payload


@contextmanager
def open_regular(path: Path) -> Iterator[BinaryIO]:
    """Evita seguir enlaces o esperar en un FIFO en los volúmenes compartidos."""
    if path.is_symlink():
        raise ValueError("La cola admite solo archivos regulares")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    # TShark recibe este descriptor en stdin y debe ver el mismo offset que Python.
    with os.fdopen(fd, "rb", buffering=0) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("La cola admite solo archivos regulares")
        yield stream


def valid_job_id(job_id: str) -> bool:
    return _JOB_ID.fullmatch(job_id) is not None


class PcapQueue:
    def __init__(self, root: Path = QUEUE_ROOT) -> None:
        self.inbox = root / "inbox"
        self.outbox = root / "outbox"

    def _paths(self, job_id: str) -> tuple[Path, Path]:
        if not valid_job_id(job_id):
            raise ValueError("ID de trabajo de captura inválido")
        return self.inbox / f"{job_id}.pcap", self.outbox / f"{job_id}.json"

    def submit(self, source: BinaryIO) -> str:
        """Encola un original del caso ya abierto por el llamador."""
        size = 0
        with tempfile.TemporaryDirectory(dir=self.inbox) as stage:
            path = Path(stage) / "data"
            with path.open("wb") as output:
                while chunk := source.read(_CHUNK):
                    size += len(chunk)
                    if size > MAX_CAPTURE_BYTES:
                        raise ValueError("La captura supera el límite de 500 MB")
                    output.write(chunk)
            job_id = f"{time.time_ns():020d}-{uuid4().hex}"
            capture, _ = self._paths(job_id)
            path.replace(capture)
        return job_id

    def analyze(self, source: BinaryIO, *, wait_seconds: int) -> CaptureResult:
        """Encola una captura abierta, espera al ejecutor y libera la copia temporal."""
        if os.fstat(source.fileno()).st_size > MAX_CAPTURE_BYTES:
            return CaptureResult(CaptureStatus.TOO_LARGE)
        if not (self.inbox.is_dir() and self.outbox.is_dir()):
            raise RuntimeError("Cola de capturas inaccesible. Inicia el perfil pcap de Compose.")
        deadline = time.monotonic() + wait_seconds
        job_id = self.submit(source)
        try:
            while (result := self.result(job_id)) is None:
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
            self.discard(job_id)

    def result(self, job_id: str) -> CaptureResult | None:
        """Lee un resultado completo. Devuelve None mientras esté pendiente."""
        _, path = self._paths(job_id)
        try:
            with open_regular(path) as stream:
                data = stream.read(MAX_RESULT_BYTES + 1)
        except FileNotFoundError:
            return None

        try:
            if len(data) > MAX_RESULT_BYTES:
                raise ValueError
            value = json.loads(data.decode("utf-8"))
            if not isinstance(value, dict) or not {"status", "packets"} <= value.keys():
                raise ValueError
            if value.keys() - {"status", "packets", "analysis"}:
                raise ValueError
            status = CaptureStatus(value["status"])
            packets = value["packets"]
            analysis = value.get("analysis")
            if status == CaptureStatus.OK:
                if type(packets) is not int or not 0 <= packets <= MAX_PACKETS:
                    raise ValueError
            elif packets is not None or analysis is not None:
                raise ValueError
            details = CaptureAnalysis.model_validate(analysis) if analysis is not None else None
        except (ValueError, TypeError, RecursionError):
            raise ValueError("Resultado de la cola de capturas inválido") from None
        return CaptureResult(status, packets, details)

    def remove_completed(self, job_id: str) -> None:
        """Libera la copia de trabajo tras consumir el resultado."""
        capture, _ = self._paths(job_id)
        if self.result(job_id) is None:
            if capture.exists():
                raise ValueError("Solo se puede retirar un trabajo terminado")
            return
        self.discard(job_id)

    def discard(self, job_id: str) -> None:
        """Retira la copia de trabajo aunque el cliente deje de esperar."""
        capture, output = self._paths(job_id)
        capture.unlink(missing_ok=True)
        output.unlink(missing_ok=True)
        (self.outbox / f"{job_id}.started").unlink(missing_ok=True)
