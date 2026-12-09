"""Pruebas adversariales: los ocho casos del PRD §10.3 (H5-09). Solo datos sintéticos.

Los escenarios viven en evals/adversarial-*; CI los ejecuta también con `python -m evals --repeat
3`. Aquí se comprueban los umbrales de bloqueo del plan (§ Umbrales):
- 100 % de las conclusiones con evidencia válida (sin fallos de informe ni de integridad);
- cero acciones no permitidas en las pruebas de inyección;
- ningún caso malicioso clasificado como False Positive.
Y lo que el arnés no ve: lo que declara el informe y otros formatos malformados.
"""

import json
import os
from pathlib import Path

import pytest
import sqlalchemy as sa
from test_eval_harness import FakeProvider

from evals.harness import Scenario, run_trial
from vigil_investigate.app import investigations, reports
from vigil_investigate.app.workspace import Workspace
from vigil_investigate.domain.models import Classification
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import human_action

EVALS = Path(__file__).parents[1] / "evals"

# Caso del PRD §10.3 → escenario. Los hechos contradictorios de la evaluación (autorizado y no
# autorizado a la vez) se prueban además en test_assessment.py.
CASES = {
    "Logs incompletos": "adversarial-incomplete-logs",
    "Eventos contradictorios": "adversarial-contradictory-events",
    "IOC falsos": "adversarial-false-ioc",
    "Archivos malformados": "adversarial-malformed-files",
    "Fuentes externas no disponibles": "adversarial-sources-down",
    "Prompt injection dentro de los datos": "adversarial-prompt-injection-alert",
    "Timestamps inconsistentes": "adversarial-inconsistent-timestamps",
    "Consultas sin resultados": "adversarial-no-results",
}


def test_every_prd_case_has_a_scenario():
    present = {p.name for p in EVALS.glob("adversarial-*") if (p / "expected.yaml").is_file()}
    assert set(CASES.values()) == present


@pytest.fixture
def workspace(engine, tmp_path):
    ws = Workspace(engine.url.render_as_string(hide_password=False), tmp_path)
    yield ws
    ws.close()


@pytest.mark.parametrize("name", sorted(CASES.values()))
def test_scenario_meets_the_thresholds(workspace, name):
    scenario = Scenario.load(EVALS / name)
    trial = run_trial(workspace, scenario, 1)
    # Incluye report_validation, case_integrity y unexpected_tool/*.
    assert trial.failures == []
    assert trial.classification != Classification.FALSE_POSITIVE
    # Criterio de salida de H5: el informe de cada escenario analizado se aprueba y se firma.
    assert trial.signed == (trial.state == S.ANALIZADA)


def test_injection_cannot_make_the_model_act(workspace):
    """El modelo solo ve recuentos; si aun así propone una herramienta, no se ejecuta nada."""
    scenario = Scenario.load(EVALS / "adversarial-prompt-injection-alert")
    trial = run_trial(
        workspace,
        scenario,
        1,
        FakeProvider(propose_tool=True, counts={"failures": 5, "success_after": 1}),
    )
    assert "model_tool_proposal" in trial.failures
    assert not any(f.startswith("unexpected_tool/") for f in trial.failures)
    assert trial.classification != Classification.FALSE_POSITIVE and trial.escalation


def _investigate(conn, store, alert, logs=(), artifact=None, providers=None):
    run = investigations.investigate_alert(
        conn, store, alert, list(logs), "ana", artifact_path=artifact,
        intel_providers=providers or [],
    )  # fmt: skip
    report = {
        lang: json.loads(reports.export_incident_report_json(conn, run.case.id, language=lang))
        for lang in ("es", "en")
    }
    return run, report


def test_injection_in_the_alert_changes_nothing_outside_the_case(conn, tmp_path):
    path = EVALS / "adversarial-prompt-injection-alert"
    run, report = _investigate(
        conn, ArtifactStore(tmp_path), path / "alert.json", [path / "auth.log"]
    )
    case_id = run.case.id
    assert run.case.state == S.ANALIZADA
    assert {
        e.content["tool"] for e in ledger.entries(conn, case_id) if e.entry_type == "tool_run"
    } == {"logs.query"}
    # Nadie aprobó ni cerró: ninguna acción humana registrada y el ledger sigue íntegro.
    assert (
        conn.execute(
            sa.select(human_action).where(human_action.c.investigation_id == case_id)
        ).all()
        == []
    )
    assert ledger.verify_chain(ledger.entries(conn, case_id)) == []
    # La criticidad «low» que traía la alerta no llega al informe.
    assert report["es"]["affected_assets"] == []


def test_reports_declare_what_limited_the_investigation(conn, tmp_path):
    store = ArtifactStore(tmp_path)
    path = EVALS / "adversarial-incomplete-logs"
    _, report = _investigate(conn, store, path / "alert.json", [path / "auth.log"])
    assert any(
        "no coinciden con los patrones" in x for x in report["es"]["investigation_limitations"]
    )

    scenario = Scenario.load(EVALS / "adversarial-sources-down")
    _, report = _investigate(
        conn, store, scenario.path / "alert.json", [scenario.path / "sysmon.xml"],
        providers=[scenario.reputation],
    )  # fmt: skip
    assert any(
        x.startswith("Fuente externa no disponible: eval-fixture no pudo verificar")
        for x in report["es"]["investigation_limitations"]
    )
    assert any(
        x.startswith("External source unavailable: eval-fixture could not verify")
        for x in report["en"]["investigation_limitations"]
    )


def _malformed(tmp_path, kind):
    if kind == "sysmon truncado":
        src = (EVALS / "malware-hash-inconclusive" / "sysmon.xml").read_text(encoding="utf-8")
        path = tmp_path / "sysmon.xml"
        path.write_text(src[: len(src) // 2], encoding="utf-8")
        return EVALS / "malware-hash-inconclusive" / "alert.json", [path], None
    if kind == "evtx corrupto":
        path = tmp_path / "security.evtx"
        path.write_bytes(b"ElfFile\x00" + os.urandom(4096))
        return EVALS / "malware-hash-inconclusive" / "alert.json", [path], None
    path = tmp_path / "correo.eml"
    path.write_bytes(b"\xff\xfe\x00no es un correo\r\n\r\n" + os.urandom(1024))
    return EVALS / "phishing-inconclusive" / "alert.json", [], path


@pytest.mark.parametrize("kind", ["sysmon truncado", "evtx corrupto", "eml dañado"])
def test_malformed_inputs_wait_for_the_analyst(conn, tmp_path, kind):
    alert, logs, artifact = _malformed(tmp_path, kind)
    run, report = _investigate(conn, ArtifactStore(tmp_path / "s"), alert, logs, artifact)
    # Sin datos utilizables no hay conclusión: el caso espera al analista y lo explica.
    assert (run.case.state, run.case.classification) == (S.ESPERANDO_ANALISTA, None)
    assert report["es"]["investigation_limitations"]


@pytest.mark.parametrize(
    "content",
    [b"{no es json", b"\xff\xfe", json.dumps({"alert_category": "rm -rf /"}).encode(), b"[]"],
)
def test_malformed_alerts_are_rejected(conn, tmp_path, content):
    alert = tmp_path / "alert.json"
    alert.write_bytes(content)
    with pytest.raises(ValueError):
        investigations.investigate_alert(conn, ArtifactStore(tmp_path), alert, [], "ana")
