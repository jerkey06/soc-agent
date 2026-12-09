"""Prueba el ejecutor real desde el contenedor de aplicación."""

import io
import struct
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from soc_agent.pcap.queue import MAX_CAPTURE_BYTES, CaptureResult, CaptureStatus, PcapQueue

# Trama Ethernet sintética con EtherType experimental y sin contenido de aplicación.
_FRAME = bytes.fromhex("02000000000202000000000188b5") + bytes(46)
_PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
_PCAP = _PCAP_HEADER + struct.pack("<IIII", 1, 0, len(_FRAME), len(_FRAME)) + _FRAME
_PCAPNG_SIZE = 32 + len(_FRAME)
_PCAPNG = (
    struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    + struct.pack("<IIHHII", 1, 20, 1, 0, 65535, 20)
    + struct.pack("<IIIIIII", 6, _PCAPNG_SIZE, 0, 0, 0, len(_FRAME), len(_FRAME))
    + _FRAME
    + struct.pack("<I", _PCAPNG_SIZE)
)


def main() -> None:
    queue = PcapQueue()
    good = CaptureResult(CaptureStatus.OK, 1)
    experiments = (
        ("PCAP", _PCAP, good),
        ("PCAP truncado", _PCAP[:-1], CaptureResult(CaptureStatus.INVALID_CAPTURE)),
        ("PCAPNG", _PCAPNG, good),
    )
    for label, capture, expected in experiments:
        job = queue.submit(io.BytesIO(capture))
        check_result(queue, job, label, expected)

    # Publica un archivo disperso para probar el límite real del worker sin copiar 500 MB.
    with TemporaryDirectory(dir=queue.inbox) as stage:
        source = Path(stage) / "data"
        with source.open("wb") as capture:
            capture.truncate(MAX_CAPTURE_BYTES + 1)
        job = f"{time.time_ns():020d}-{uuid4().hex}"
        source.replace(queue.inbox / f"{job}.pcap")
    check_result(queue, job, "PCAP fuera de límite", CaptureResult(CaptureStatus.TOO_LARGE))


def check_result(queue: PcapQueue, job: str, label: str, expected: CaptureResult) -> None:
    deadline = time.monotonic() + 30
    while (result := queue.result(job)) is None and time.monotonic() < deadline:
        time.sleep(0.1)
    assert result == expected, (label, result, expected)
    queue.remove_completed(job)
    print(label, result.status, result.packets)


if __name__ == "__main__":
    main()
