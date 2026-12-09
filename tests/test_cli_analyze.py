"""Prueba soc analyze y el retiro de su copia en la cola."""

import json

import pytest
from typer.testing import CliRunner

from soc_agent.app import captures
from soc_agent.cli.main import app
from soc_agent.pcap import worker
from soc_agent.pcap.models import CaptureAnalysis, DnsFinding
from soc_agent.pcap.queue import CaptureResult, CaptureStatus, PcapQueue

runner = CliRunner()


@pytest.fixture
def capture(tmp_path, monkeypatch):
    queue = PcapQueue(tmp_path / "spool")
    queue.inbox.mkdir(parents=True)
    queue.outbox.mkdir()
    monkeypatch.setattr(captures, "PcapQueue", lambda: queue)
    path = tmp_path / "[red] captura.pcapng"
    path.write_bytes(bytes.fromhex("0a0d0d0a"))
    return path, queue


def finish_on_submit(monkeypatch, queue, result):
    submit = queue.submit

    def finish(source):
        job_id = submit(source)
        worker._publish(queue.outbox / f"{job_id}.json", result)
        return job_id

    monkeypatch.setattr(queue, "submit", finish)


def test_analyze_shows_findings_and_json_without_database(capture, monkeypatch):
    path, queue = capture
    monkeypatch.delenv("SOC_DATABASE_URL", raising=False)
    finding = DnsFinding(source_ip=None, query_name="[red].example", packets=[7])
    details = CaptureAnalysis(
        conversations=[], dns=[], http=[], tls=[], limited=["dns"], findings=[finding]
    )
    finish_on_submit(monkeypatch, queue, CaptureResult(CaptureStatus.OK, 7, details))
    text = runner.invoke(app, ["analyze", str(path)])
    assert text.exit_code == 0
    assert "7 paquetes" in text.stdout
    assert "Contenido cifrado no inspeccionado" in text.stdout
    assert "Se alcanzaron límites en dns" in text.stdout
    assert "[red].example" in text.stdout

    result = runner.invoke(app, ["analyze", str(path), "--json"])
    assert result.exit_code == 0
    report = json.loads(result.stdout)
    assert report["status"] == "ok"
    assert report["analysis"]["findings"][0]["packets"] == [7]
    assert not report["analysis"]["encrypted_payload_inspected"]
    assert path.read_bytes() == bytes.fromhex("0a0d0d0a")
    assert list(queue.inbox.iterdir()) == list(queue.outbox.iterdir()) == []


def test_rejected_capture_returns_json_and_exit_one(capture, monkeypatch):
    path, queue = capture
    finish_on_submit(monkeypatch, queue, CaptureResult(CaptureStatus.INVALID_CAPTURE))
    result = runner.invoke(app, ["analyze", str(path), "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout) == {"status": "invalid_capture", "packets": None}
    assert not result.stderr
    assert list(queue.inbox.iterdir()) == list(queue.outbox.iterdir()) == []


def test_oversize_rejected_before_queue_write(capture, monkeypatch):
    path, queue = capture
    monkeypatch.setattr(captures, "MAX_CAPTURE_BYTES", 3)
    result = runner.invoke(app, ["analyze", str(path)])
    assert result.exit_code == 1
    assert "500 MB" in result.stderr
    assert list(queue.inbox.iterdir()) == list(queue.outbox.iterdir()) == []


def test_wait_expiry_removes_the_pending_job(capture, monkeypatch):
    path, queue = capture
    monkeypatch.setattr(captures, "WAIT_SECONDS", 0)
    result = runner.invoke(app, ["analyze", str(path), "--json"])
    assert result.exit_code == 2
    assert "Venció la espera" in result.stderr
    assert not result.stdout
    assert list(queue.inbox.iterdir()) == list(queue.outbox.iterdir()) == []


def test_missing_queue_reports_how_to_start_worker(capture):
    path, queue = capture
    queue.inbox.rmdir()
    out = runner.invoke(app, ["analyze", str(path)])
    assert out.exit_code == 2
    assert "perfil pcap" in out.stderr
