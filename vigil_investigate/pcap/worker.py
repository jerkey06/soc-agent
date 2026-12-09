"""Ejecutor de TShark sin red para extraer campos acotados por trama."""

import json
import os
import signal
import subprocess
import tempfile
import time
from contextlib import suppress
from pathlib import Path
from threading import Event, Timer
from typing import BinaryIO

from vigil_investigate.pcap.fields import TSHARK_FIELDS, FieldCollector
from vigil_investigate.pcap.queue import (
    MAX_CAPTURE_BYTES,
    MAX_PACKETS,
    MAX_RESULT_BYTES,
    CaptureResult,
    CaptureStatus,
    PcapQueue,
    open_regular,
    valid_job_id,
)

TIMEOUT_SECONDS = 300
_MAGIC = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}
_ROW_BYTES = 512 * 1024
_COMMAND = (
    "tshark",
    "-n",
    "-r",
    "-",
    "-c",
    str(MAX_PACKETS + 1),
    "-T",
    "ek",
    *(arg for field in TSHARK_FIELDS for arg in ("-e", field)),
)


def _read_packets(stdout: BinaryIO) -> CaptureResult:
    fields = FieldCollector()
    count = 0
    while index := stdout.readline(_ROW_BYTES + 1):
        if len(index) > _ROW_BYTES:
            return CaptureResult(CaptureStatus.OUTPUT_LIMIT)
        if not index.startswith(b'{"index":'):
            raise ValueError("Registro de TShark inesperado")
        row = stdout.readline(_ROW_BYTES + 1)
        if len(row) > _ROW_BYTES:
            return CaptureResult(CaptureStatus.OUTPUT_LIMIT)
        count += 1
        if count > MAX_PACKETS:
            return CaptureResult(CaptureStatus.PACKET_LIMIT)
        packet = json.loads(row)
        layers = packet.get("layers") if isinstance(packet, dict) else None
        if not isinstance(layers, dict) or layers.get("frame_number") != [str(count)]:
            raise ValueError("Número de trama inesperado")
        fields.add(layers, count)
    return CaptureResult(CaptureStatus.OK, count, fields.finish())


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    if os.name == "posix":
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    else:
        process.kill()


def _tshark(source: BinaryIO) -> CaptureResult:
    with subprocess.Popen(
        _COMMAND,
        stdin=source,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        expired = Event()

        def timeout() -> None:
            expired.set()
            _stop(process)

        # Vence aunque el proceso deje de escribir o la lectura de una línea se bloquee.
        timer = Timer(TIMEOUT_SECONDS, timeout)
        timer.start()
        try:
            try:
                result = _read_packets(process.stdout)
            except (TypeError, ValueError, RecursionError):
                result = CaptureResult(CaptureStatus.FAILED)
            if result.status != CaptureStatus.OK:
                _stop(process)
            code = process.wait()
        finally:
            timer.cancel()

        if expired.is_set():
            return CaptureResult(CaptureStatus.TIMEOUT)
        if code > 0:
            return CaptureResult(CaptureStatus.INVALID_CAPTURE)
        if code < 0 and result.status == CaptureStatus.OK:
            return CaptureResult(CaptureStatus.FAILED)
        return result


def inspect_capture(path: Path) -> CaptureResult:
    try:
        with open_regular(path) as source:
            if os.fstat(source.fileno()).st_size > MAX_CAPTURE_BYTES:
                return CaptureResult(CaptureStatus.TOO_LARGE)
            if source.read(4) not in _MAGIC:
                return CaptureResult(CaptureStatus.INVALID_CAPTURE)
            source.seek(0)
            return _tshark(source)
    except (OSError, ValueError):
        return CaptureResult(CaptureStatus.FAILED)


def _publish(path: Path, result: CaptureResult) -> None:
    with tempfile.TemporaryDirectory(dir=path.parent) as stage:
        staged = Path(stage) / "data"
        data = json.dumps(result.document(), ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        if len(data) > MAX_RESULT_BYTES:
            data = b'{"status":"output_limit","packets":null}'
        staged.write_bytes(data)
        staged.replace(path)


def process_next(queue: PcapQueue) -> bool:
    """Procesa el siguiente archivo publicado en orden de llegada."""
    for capture in sorted(queue.inbox.glob("*.pcap")):
        job_id = capture.stem
        if not valid_job_id(job_id):
            continue
        output = queue.outbox / f"{job_id}.json"
        if output.exists() or not capture.exists():
            continue
        started = queue.outbox / f"{job_id}.started"
        if started.exists():
            # Un reinicio interrumpió el trabajo. La cola puede seguir con el siguiente.
            result = CaptureResult(CaptureStatus.FAILED)
        else:
            started.touch()
            result = inspect_capture(capture)
        _publish(output, result)
        if not capture.exists():
            # El cliente pudo cancelar entre la lectura de la captura y la publicación.
            output.unlink(missing_ok=True)
        started.unlink(missing_ok=True)
        return True
    return False


def main() -> None:
    import fcntl

    queue = PcapQueue()
    with (queue.outbox / ".worker.lock").open("a") as lock:
        # El bloqueo se libera automáticamente al morir el proceso.
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            if not process_next(queue):
                time.sleep(0.25)


if __name__ == "__main__":
    main()
