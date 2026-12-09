"""Contrato de la cola y límites del ejecutor de capturas."""

import io
import json
import sys

import pytest

from vigil_investigate.pcap import queue as queue_module
from vigil_investigate.pcap import worker
from vigil_investigate.pcap.queue import CaptureResult, CaptureStatus, PcapQueue


@pytest.fixture
def capture_queue(tmp_path):
    queue = PcapQueue(tmp_path)
    queue.inbox.mkdir()
    queue.outbox.mkdir()
    return queue


def test_queue_publishes_complete_jobs_and_removes_completed_copy(capture_queue, monkeypatch):
    first, second = [capture_queue.submit(io.BytesIO(data)) for data in (b"first", b"second")]
    assert capture_queue.result(first) is None
    with pytest.raises(ValueError, match="terminado"):
        capture_queue.remove_completed(first)

    def inspect_capture(path):
        count = len(path.read_bytes())
        return CaptureResult(CaptureStatus.OK, count)

    monkeypatch.setattr(worker, "inspect_capture", inspect_capture)
    assert worker.process_next(capture_queue)
    assert capture_queue.result(first) == CaptureResult(CaptureStatus.OK, 5)
    assert capture_queue.result(second) is None
    assert worker.process_next(capture_queue)
    assert capture_queue.result(second) == CaptureResult(CaptureStatus.OK, 6)
    assert not worker.process_next(capture_queue)
    capture_queue.remove_completed(first)
    capture_queue.remove_completed(first)
    assert not (capture_queue.inbox / f"{first}.pcap").exists()
    assert capture_queue.result(first) is None


def test_size_limit_leaves_no_incomplete_job(capture_queue, monkeypatch):
    monkeypatch.setattr(queue_module, "MAX_CAPTURE_BYTES", 4)
    with pytest.raises(ValueError, match="500 MB"):
        capture_queue.submit(io.BytesIO(b"12345"))
    assert list(capture_queue.inbox.iterdir()) == []


@pytest.mark.parametrize(
    "payload",
    [
        {"status": "ok", "packets": True},
        {"status": "timeout", "packets": 1},
        {"status": "ok", "packets": 1, "extra": "unexpected"},
        {"status": "ok", "packets": 1000001},
    ],
)
def test_rejects_invalid_worker_results(capture_queue, payload):
    job_id = capture_queue.submit(io.BytesIO(b"input"))
    (capture_queue.outbox / f"{job_id}.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="Resultado"):
        capture_queue.result(job_id)
    with pytest.raises(ValueError, match="ID"):
        capture_queue.result("../another-case")


def test_restored_worker_skips_interrupted_job_and_continues(capture_queue):
    first = capture_queue.submit(io.BytesIO(b"was interrupted"))
    second = capture_queue.submit(io.BytesIO(b"bad header"))
    (capture_queue.outbox / f"{first}.started").touch()
    assert worker.process_next(capture_queue)
    assert capture_queue.result(first) == CaptureResult(CaptureStatus.FAILED)
    assert worker.process_next(capture_queue)
    assert capture_queue.result(second) == CaptureResult(CaptureStatus.INVALID_CAPTURE)


def test_worker_terminates_timed_out_subprocess(tmp_path, monkeypatch):
    capture = tmp_path / "example.pcap"
    capture.write_bytes(bytes.fromhex("d4c3b2a1"))
    monkeypatch.setattr(worker, "TIMEOUT_SECONDS", 0.1)
    monkeypatch.setattr(worker, "_COMMAND", (sys.executable, "-c", "import time; time.sleep(10)"))
    assert worker.inspect_capture(capture) == CaptureResult(CaptureStatus.TIMEOUT)


def test_worker_discards_a_result_published_after_client_timeout(capture_queue, monkeypatch):
    queue = capture_queue
    job_id = queue.submit(io.BytesIO(b"capture"))

    def inspect_capture(path):
        assert path.exists()
        queue.discard(job_id)
        return CaptureResult(CaptureStatus.OK, 0)

    monkeypatch.setattr(worker, "inspect_capture", inspect_capture)
    assert worker.process_next(queue)
    assert queue.result(job_id) is None
    assert list(queue.inbox.iterdir()) == list(queue.outbox.iterdir()) == []
