"""Playbooks defensivos de red y correo con originales sintéticos."""

import json
from contextlib import contextmanager
from pathlib import Path

import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from vigil_investigate.app import investigations, workspace
from vigil_investigate.cli.main import app
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.pcap import worker
from vigil_investigate.pcap.models import CaptureAnalysis
from vigil_investigate.pcap.queue import CaptureResult, CaptureStatus, PcapQueue
from vigil_investigate.reporting.models import IncidentReport
from vigil_investigate.storage.tables import evidence
from vigil_investigate.tools import pcap as pcap_tool

runner = CliRunner()


class _Workspace:
    def __init__(self, conn, root):
        self.conn = conn
        self.store = ArtifactStore(root)

    @contextmanager
    def transaction(self):
        with self.conn.begin_nested():
            yield self.conn

    def close(self):
        pass


@pytest.fixture
def session(conn, monkeypatch, tmp_path):
    ws = _Workspace(conn, tmp_path / "store")
    monkeypatch.setattr(workspace.Workspace, "from_env", lambda: ws)
    return conn, tmp_path


def run_alert(root, category, artifact=None):
    alert = root / "alert.json"
    alert.write_text(
        json.dumps({"alert_category": category, "artifact_id": "ART-declarado-en-alerta"}),
        encoding="utf-8",
    )
    args = ["investigate", str(alert), "--json"]
    if artifact is not None:
        args.extend(["--artifact", str(artifact)])
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def report(case_id, language="es"):
    response = runner.invoke(app, ["report", case_id, "--language", language])
    assert response.exit_code == 0, response.output
    return IncidentReport.model_validate_json(response.stdout)


def queue_with_worker(tmp_path, monkeypatch):
    queue = PcapQueue(tmp_path / "queue")
    queue.inbox.mkdir(parents=True)
    queue.outbox.mkdir()
    monkeypatch.setattr(pcap_tool, "PcapQueue", lambda: queue)
    submit = queue.submit

    def run(source):
        job = submit(source)
        assert worker.process_next(queue)
        return job

    monkeypatch.setattr(queue, "submit", run)
    return queue


def test_network_case_keeps_frame_evidence_and_requests_review(session, monkeypatch):
    conn, root = session
    queue = queue_with_worker(root, monkeypatch)
    original = root / "capture.pcapng"
    original.write_bytes(
        (Path(__file__).parents[1] / "tests/fixtures/pcap/heuristics.pcapng").read_bytes()
    )
    analysis = CaptureAnalysis.model_validate(
        {
            "conversations": [],
            "dns": [],
            "http": [],
            "tls": [],
            "limited": ["dns"],
            "findings": [
                {
                    "kind": "beaconing",
                    "source_ip": "10.0.0.10",
                    "destination_ip": "198.51.100.20",
                    "destination_port": 4443,
                    "transport": "tcp",
                    "packets": [1, 2, 3, 4, 5],
                    "period_ms": 1000,
                }
            ],
        }
    )
    # La prueba de Compose comprueba la disección real de este mismo original.
    dns = {
        "packet": 6,
        "response": False,
        "query_names": ["synthetic.example"],
        "query_types": [1],
        "addresses": [],
        "cnames": [],
    }
    data = analysis.model_dump(mode="json")
    data["dns"] = [dns]
    result = CaptureResult(CaptureStatus.OK, 6, CaptureAnalysis.model_validate(data))
    monkeypatch.setattr(worker, "inspect_capture", lambda _: result)

    investigation = run_alert(root, "suspicious_network_connection", original)
    case = investigation["case"]
    assert case["playbook_id"] == "suspicious-network-connection"
    assert case["state"] == "ANALIZADA" and case["classification"] == "inconclusive"
    assert case["confidence"] == "low"
    assert investigation["escalation_reasons"] == ["capture.beaconing > 0"]
    assert investigation["telemetry_gaps"][0]["kind"] == "partial_result"
    (run,) = investigation["tool_runs"]
    assert run["tool_name"] == "pcap.analyze" and run["status"] == "partial"
    (ev_id,) = run["evidence_ids"]
    row = conn.execute(sa.select(evidence).where(evidence.c.id == ev_id)).one()
    assert row.kind == "pcap.analyze.output"
    assert row.content["analysis"]["findings"][0]["packets"] == [1, 2, 3, 4, 5]
    assert row.content["artifact_id"] == investigation["artifacts"][1]["id"]
    assert ledger.verify_chain(ledger.entries(conn, case["id"])) == []
    draft = report(case["id"], "en")
    assert any("encrypted contents" in text for text in draft.investigation_limitations)
    assert ev_id in draft.investigation_findings[0].evidence_ids
    assert list(queue.inbox.iterdir()) == list(queue.outbox.iterdir()) == []


@pytest.mark.parametrize("indicators", [True, False])
def test_phishing_case_distinguishes_indicators_from_a_regular_link(session, indicators):
    conn, root = session
    original = root / "correo.eml"
    signs = (
        b"Reply-To: otro@respuesta.example\r\nAuthentication-Results: mx.example; dmarc=fail\r\n"
        if indicators
        else b"Reply-To: ana@origen.example\r\n"
    )
    original.write_bytes(
        b"From: ana@origen.example\r\n"
        + signs
        + b"Subject: Mensaje sintetico\r\n\r\nhttps://pagina.example/aviso\r\n"
    )
    investigation = run_alert(root, "phishing", original)
    case = investigation["case"]
    assert case["playbook_id"] == "phishing"
    assert case["state"] == "ANALIZADA" and case["classification"] == "inconclusive"
    assert investigation["telemetry_gaps"] == []
    assert investigation["escalation_reasons"] == (
        ["mail.sender_mismatches > 0", "mail.declared_dmarc_failures > 0"] if indicators else []
    )
    (run,) = investigation["tool_runs"]
    assert run["tool_name"] == "email.analyze"
    (ev_id,) = run["evidence_ids"]
    row = conn.execute(sa.select(evidence).where(evidence.c.id == ev_id)).one()
    assert row.content["authentication_verified"] is False
    assert row.content["urls"][0]["source_refs"] == ["mime:1"]
    draft = report(case["id"])
    (finding,) = draft.investigation_findings
    assert ev_id in finding.evidence_ids
    assert any("declaraciones del correo" in text for text in draft.investigation_limitations)
    assert ledger.verify_chain(ledger.entries(conn, case["id"])) == []


@pytest.mark.parametrize("category", ["suspicious_network_connection", "phishing"])
def test_playbook_pauses_without_an_artifact_selected_by_analyst(session, category):
    _, root = session
    investigation = run_alert(root, category)
    assert investigation["case"]["state"] == "ESPERANDO_ANALISTA"
    assert investigation["missing_data"] == ["artifact_id"]
    assert investigation["escalation_reasons"] == []
    assert investigation["tool_runs"] == []


@pytest.mark.parametrize("empty", [False, True])
def test_invalid_or_empty_capture_leaves_case_waiting(session, monkeypatch, empty):
    _, root = session
    queue = queue_with_worker(root, monkeypatch)
    original = root / "unusable.pcap"
    original.write_bytes(b"texto sin cabecera de captura")
    if empty:
        analysis = CaptureAnalysis(conversations=[], dns=[], http=[], tls=[], limited=[])
        monkeypatch.setattr(
            worker, "inspect_capture", lambda _: CaptureResult(CaptureStatus.OK, 0, analysis)
        )
    investigation = run_alert(root, "suspicious_network_connection", original)
    assert investigation["case"]["state"] == "ESPERANDO_ANALISTA"
    assert investigation["escalation_reasons"] == []
    (gap,) = investigation["telemetry_gaps"]
    assert gap["kind"] == ("missing_records" if empty else "step_unavailable")
    if not empty:
        assert "invalid_capture" in gap["message"]
    assert list(queue.inbox.iterdir()) == list(queue.outbox.iterdir()) == []


def test_oversize_network_capture_is_rejected_before_attachment(tmp_path, monkeypatch):
    alert = tmp_path / "alert.json"
    alert.write_text('{"alert_category":"suspicious_network_connection"}', encoding="utf-8")
    original = tmp_path / "large.pcap"
    original.write_bytes(b"sample")
    monkeypatch.setattr(investigations, "MAX_CAPTURE_BYTES", 1)
    with pytest.raises(ValueError, match="500 MB"):
        investigations.investigate_alert(None, None, alert, (), "ana", artifact_path=original)
