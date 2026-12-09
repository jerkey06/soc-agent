"""Prueba vigil analyze y el retiro de su copia en la cola."""

import json

import pytest
from typer.testing import CliRunner

from vigil_investigate.app import captures
from vigil_investigate.cli.main import app
from vigil_investigate.pcap import queue as queue_module
from vigil_investigate.pcap import worker
from vigil_investigate.pcap.models import CaptureAnalysis, DnsFinding
from vigil_investigate.pcap.queue import CaptureResult, CaptureStatus, PcapQueue
from vigil_investigate.tools import email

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
    monkeypatch.delenv("VIGIL_DATABASE_URL", raising=False)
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
    monkeypatch.setattr(queue_module, "MAX_CAPTURE_BYTES", 3)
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


def test_analyze_email_locally_with_text_and_json(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGIL_DATABASE_URL", raising=False)
    monkeypatch.delenv("VIGIL_ARTIFACT_DIR", raising=False)

    def no_capture(_):
        pytest.fail("Analizar un correo no debe usar la cola PCAP")

    monkeypatch.setattr(captures, "analyze", no_capture)
    message = tmp_path / "mensaje de prueba.EML"
    raw = (
        b"From: ana@origen.example\r\n"
        b"Reply-To: otro@respuesta.example\r\n"
        b"Authentication-Results: mx.example; dmarc=fail\r\n"
        b"Subject: Aviso\r\n\r\n"
        b"https://pagina.example/aviso\r\n"
    )
    message.write_bytes(raw)
    result = runner.invoke(app, ["analyze", str(message)])
    assert result.exit_code == 0
    assert "Autenticación declarada, sin verificación" in result.stdout
    assert "DMARC fail" in result.stdout
    assert "origen.example → respuesta.example" in result.stdout
    assert "1 URLs" in result.stdout

    result = runner.invoke(app, ["analyze", str(message), "--json"])
    assert result.exit_code == 0
    report = json.loads(result.stdout)
    assert report["status"] == "ok"
    assert report["analysis"]["artifact_id"] is None
    assert report["analysis"]["authentication_verified"] is False
    assert report["analysis"]["urls"] == [
        {"value": "https://pagina.example/aviso", "source_refs": ["mime:1"]},
    ]
    assert message.read_bytes() == raw


def test_analyze_email_partial_keeps_available_analysis(tmp_path):
    message = tmp_path / "partial.eml"
    message.write_bytes(
        b"From: ana@example.test\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=datos.txt\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n@@@\r\n"
    )
    result = runner.invoke(app, ["analyze", str(message), "--json"])
    assert result.exit_code == 0
    report = json.loads(result.stdout)
    assert report["status"] == "partial"
    assert report["analysis"]["attachments"][0]["sha256"] is None
    assert "Hay partes MIME sin contenido decodificable" in report["limitations"]


def test_analyze_invalid_eml_returns_structured_error(tmp_path):
    message = tmp_path / "invalid.eml"
    message.write_bytes(b"texto sin cabeceras")
    result = runner.invoke(app, ["analyze", str(message), "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout) == {
        "status": "error",
        "analysis": None,
        "limitations": ["No se reconocieron cabeceras de correo"],
    }
    assert not result.stderr


def test_analyze_eml_rejects_oversize(tmp_path, monkeypatch):
    message = tmp_path / "oversize.eml"
    message.write_bytes(b"From: ana@example.test\r\n\r\nHola")
    monkeypatch.setattr(email, "MAX_MESSAGE_BYTES", 20)
    result = runner.invoke(app, ["analyze", str(message)])
    assert result.exit_code == 1
    assert "10 MiB" in result.stderr


def test_analyze_email_file_access_error(tmp_path):
    result = runner.invoke(app, ["analyze", str(tmp_path / "missing.eml"), "--json"])
    assert result.exit_code == 2
    assert "Error al analizar el correo" in result.stderr
    assert not result.stdout
