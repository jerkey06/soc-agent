"""Ejecutor de TShark sin red para leer capturas completas y contar sus paquetes."""

import json
import os
import signal
import subprocess
import tempfile
import time
from contextlib import suppress
from dataclasses import asdict
from pathlib import Path
from typing import BinaryIO

from soc_agent.pcap.queue import (
    MAX_CAPTURE_BYTES,
    MAX_PACKETS,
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
_COMMAND = (
    "tshark",
    "-n",
    "-r",
    "-",
    "-c",
    str(MAX_PACKETS + 1),
    "-T",
    "fields",
    "-e",
    "frame.number",
)


def _tshark(source: BinaryIO) -> CaptureResult:
    # El stdout temporal vive en el tmpfs acotado del contenedor.
    with (
        tempfile.TemporaryFile() as output,
        subprocess.Popen(
            _COMMAND,
            stdin=source,
            stdout=output,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as process,
    ):
        try:
            code = process.wait(timeout=TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            return CaptureResult(CaptureStatus.TIMEOUT)

        if code != 0:
            status = CaptureStatus.INVALID_CAPTURE if code > 0 else CaptureStatus.FAILED
            return CaptureResult(status)
        output.seek(0)
        count = 0
        while line := output.readline(16):
            if line != f"{count + 1}\n".encode():
                return CaptureResult(CaptureStatus.FAILED)
            count += 1
            if count > MAX_PACKETS:
                return CaptureResult(CaptureStatus.PACKET_LIMIT)
        return CaptureResult(CaptureStatus.OK, count)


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
        staged.write_text(json.dumps(asdict(result)), encoding="utf-8")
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
