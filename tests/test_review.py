"""Revisión humana de un caso analizado: vigil review (H5-05), con datos sintéticos."""

import json
from contextlib import contextmanager
from datetime import timedelta
from io import BytesIO

import pytest
import sqlalchemy as sa
from docx import Document
from pydantic import ValidationError
from pypdf import PdfReader
from typer.testing import CliRunner

from vigil_investigate.app import investigations, reports, review, workspace
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.core import states
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger, signing
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.reporting.validation import ReportValidationError
from vigil_investigate.storage.tables import alert, evidence, human_action, investigation

runner = CliRunner()


@pytest.fixture(autouse=True)
def _signing_key(tmp_path_factory, monkeypatch):
    """Aprobar firma la versión final (H5-06): cada prueba tiene su clave."""
    key = tmp_path_factory.mktemp("clave") / "firma.pem"
    signing.generate(key)
    monkeypatch.setenv("VIGIL_SIGNING_KEY", str(key))


# --- Sin base de datos ---


def test_correction_needs_a_change_and_a_reason():
    with pytest.raises(ValidationError, match="clasificación"):
        review.Correction(reason="porque sí")
    with pytest.raises(ValidationError):
        review.Correction(classification="true_positive", reason=" ")


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--aprobar", "--mas", "faltan logs"], "una sola decisión"),
        (["--clasificacion", "true_positive"], "reason"),
    ],
)
def test_cli_rejects_bad_combinations_before_touching_the_case(args, message):
    result = runner.invoke(app, ["review", "INC-00001", *args])
    assert result.exit_code == 2 and message in result.stderr


# --- Con PostgreSQL ---


class _Workspace:
    def __init__(self, conn, store):
        self.conn, self.store = conn, store

    @contextmanager
    def transaction(self):
        with self.conn.begin_nested():
            yield self.conn

    def close(self):
        pass


def _analyzed(conn, tmp_path, **extra) -> str:
    tmp_path.mkdir(parents=True, exist_ok=True)
    alert = tmp_path / "alert.json"
    alert.write_text(json.dumps({
        "alert_category": "authentication_failure", "source": "synthetic",
        "rule": "SSH authentication", "source_ip": "203.0.113.7", "target_host": "srv",
        "target_account": "ana",
        "window": {"start": "2026-12-08T12:00:00Z", "end": "2026-12-08T12:01:00Z"},
    } | extra), "utf-8")  # fmt: skip
    log = tmp_path / "auth.log"
    log.write_text(
        "".join(
            f"2026-12-08T12:00:{n:02d}Z srv sshd[41]: {status} password for ana "
            "from 203.0.113.7 port 22 ssh2\n"
            for n, status in enumerate(["Failed"] * 5 + ["Accepted"])
        ),
        "utf-8",
    )
    store = ArtifactStore(tmp_path / "store")
    run = investigations.investigate_alert(conn, store, alert, [log], "ana")
    assert run.case.state == S.ANALIZADA
    return run.case.id


def _actions(conn, case_id):
    rows = conn.execute(
        sa.select(human_action.c.user, human_action.c.action, human_action.c.reason)
        .where(human_action.c.investigation_id == case_id)
        .order_by(human_action.c.created_at, human_action.c.action)
    )
    return [tuple(r) for r in rows]


def test_summary_does_not_change_the_case(conn, tmp_path):
    case_id = _analyzed(conn, tmp_path)
    view = review.review_summary(conn, case_id)
    assert view.case.state == S.ANALIZADA and view.corrections == 0
    assert view.assessment.classification == "inconclusive"
    assert view.escalation_reasons == ["success_after.count > 0"]
    assert view.report_issues == []
    assert states.get(conn, case_id).state == S.ANALIZADA and _actions(conn, case_id) == []


def test_correction_is_recorded_and_reaches_the_report(conn, tmp_path):
    case_id = _analyzed(conn, tmp_path)
    original = review.review_summary(conn, case_id).assessment
    correction = review.Correction(
        classification="true_positive", severity="high", reason="La cuenta no tenía acceso"
    )
    updated = review.correct_case(conn, case_id, "marta", correction)
    assert updated.classification == "true_positive" and updated.rule == original.rule

    row = conn.execute(sa.select(investigation).where(investigation.c.id == case_id)).one()
    assert (row.state, row.classification, row.severity) == (S.EN_REVISION, "true_positive", "high")
    assert _actions(conn, case_id) == [
        ("marta", "state:EN_REVISION", "revisión iniciada"),
        ("marta", "correction:classification", "La cuenta no tenía acceso"),
        ("marta", "correction:severity", "La cuenta no tenía acceso"),
    ]
    last = ledger.entries(conn, case_id)[-1]
    assert last.entry_type == "case_assessment"
    assert last.content["correction"] == {
        "by": "marta",
        "rule": original.rule,
        "reason": "La cuenta no tenía acceso",
        "changes": {
            "classification": {"from": "inconclusive", "to": "true_positive"},
            "severity": {"from": original.severity and str(original.severity), "to": "high"},
        },
    }
    report = json.loads(reports.export_incident_report_json(conn, case_id))
    assert report["conclusion"]["classification"] == "true_positive"
    assert review.review_summary(conn, case_id).corrections == 1

    with pytest.raises(ValueError, match="no cambia"):
        review.correct_case(conn, case_id, "marta", correction)
    with pytest.raises(ValueError, match="requiere un analista"):
        review.correct_case(conn, case_id, "", correction)


def test_decisions(conn, tmp_path):
    case_id = _analyzed(conn, tmp_path)
    with pytest.raises(ValueError, match="motivo"):
        review.decide_case(conn, case_id, "marta", "escalate")
    assert states.get(conn, case_id).state == S.ANALIZADA  # nada cambió

    case = review.decide_case(conn, case_id, "marta", "more", "Faltan los logs del VPN")
    assert case.state == S.RECOLECTANDO
    with pytest.raises(states.TransitionError, match="solo se revisa un caso analizado"):
        review.decide_case(conn, case_id, "marta", "approve")

    other = _analyzed(conn, tmp_path / "otro")
    assert review.decide_case(conn, other, "marta", "escalate", "Acceso confirmado").state == (
        S.ESCALADA
    )
    report = json.loads(reports.export_incident_report_json(conn, other))
    assert "Acceso confirmado" in json.dumps(report, ensure_ascii=False)


def test_approval_needs_a_valid_report(conn, tmp_path):
    case_id = _analyzed(conn, tmp_path)
    ref = next(e for e in ledger.entries(conn, case_id) if e.entry_type == "case_assessment")
    conn.execute(
        sa.update(evidence)
        .where(evidence.c.id == ref.content["evidence_ids"][0])
        .values(content={"count": 999})
    )
    with pytest.raises(ReportValidationError):
        review.decide_case(conn, case_id, "marta", "approve")
    assert states.get(conn, case_id).state == S.ANALIZADA


def test_cli_corrects_and_approves(conn, tmp_path, monkeypatch):
    case_id = _analyzed(conn, tmp_path)
    ws = _Workspace(conn, ArtifactStore(tmp_path / "store"))
    monkeypatch.setattr(workspace.Workspace, "from_env", classmethod(lambda cls: ws))
    monkeypatch.setattr(cli_main.console, "width", 200)
    monkeypatch.setenv("VIGIL_ANALYST", "marta")

    shown = runner.invoke(app, ["review", case_id])
    assert shown.exit_code == 0, shown.output
    assert "Escalamiento recomendado · success_after.count > 0" in shown.stdout

    args = ["review", case_id, "--clasificacion", "benign_true_positive",
            "--motivo", "Prueba de penetración autorizada", "--aprobar"]  # fmt: skip
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "Evaluación corregida." in result.stdout and "Caso aprobado y cerrado." in result.stdout
    assert states.get(conn, case_id).state == S.CERRADA
    assert ("marta", "state:CERRADA", "Prueba de penetración autorizada") in _actions(conn, case_id)

    again = runner.invoke(app, ["review", case_id, "--aprobar"])
    assert again.exit_code == 2 and "solo se revisa un caso analizado" in again.stderr


def test_review_and_export_warn_about_chronology_without_blocking_approval(conn, tmp_path):
    case_id = _analyzed(conn, tmp_path)
    condition = alert.c.investigation_id == case_id
    record = conn.execute(sa.select(alert).where(condition)).mappings().one()
    received = record["received_at"]
    payload = {
        **record["payload"],
        "estimated_start_at": (received - timedelta(minutes=1)).isoformat(),
        "detected_at": (received - timedelta(minutes=2)).isoformat(),
    }
    conn.execute(sa.update(alert).where(condition).values(payload=payload))

    view = review.review_summary(conn, case_id)
    assert view.report_issues == []
    (warning,) = view.report_warnings
    assert warning.code == "chronology_out_of_order"
    exported = json.loads(reports.export_incident_report_json(conn, case_id))
    assert exported["warnings"] == [warning.model_dump()]
    pdf = PdfReader(BytesIO(reports.export_incident_report_pdf(conn, case_id)))
    assert any("es posterior" in page.extract_text() for page in pdf.pages)
    docx = Document(BytesIO(reports.export_incident_report_docx(conn, case_id)))
    assert any(warning.detail in p.text for p in docx.paragraphs)
    assert review.decide_case(conn, case_id, "marta", "approve").state == S.CERRADA
    final_es = json.loads(reports.final_version(conn, case_id, "es"))
    assert final_es["warnings"] == exported["warnings"]
    final_en = json.loads(reports.final_version(conn, case_id, "en"))
    assert "is later than" in final_en["warnings"][0]["detail"]
    assert json.loads(reports.export_incident_report_json(conn, case_id)) == final_es
