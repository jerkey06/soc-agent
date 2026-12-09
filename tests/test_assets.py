"""Contexto de activos: inventario CSV/YAML y severidad por criticidad (H5-07). Datos sintéticos."""

import json

import pytest
from test_review import _analyzed, _Workspace
from typer.testing import CliRunner

from vigil_investigate.app import assets, reports, review, workspace
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.domain.models import Severity
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore

runner = CliRunner()

CSV = (
    "﻿hostname,ip,os,function,criticality,owner,internet_exposed\n"
    "SRV,192.0.2.10,Ubuntu 24.04,Bastión SSH,Critical,Infra,true\n"
    "pc-01,,,,low,,\n"
)


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, "utf-8")
    return path


# --- Sin base de datos ---


def test_parse_csv_and_yaml(tmp_path):
    items, digest = assets.parse_inventory(_write(tmp_path, "a.csv", CSV))
    srv, pc = items
    assert (srv.hostname, srv.criticality, str(srv.ip), srv.internet_exposed) == (
        "srv", Severity.CRITICAL, "192.0.2.10", True
    )  # fmt: skip
    assert (pc.ip, pc.os, pc.internet_exposed) == (None, None, False)
    assert len(digest) == 64

    yaml_text = "assets:\n  - {hostname: web-01, criticality: high, owner: Web}\n"
    (web,) = assets.parse_inventory(_write(tmp_path, "a.yaml", yaml_text))[0]
    assert (web.hostname, web.criticality, web.owner) == ("web-01", Severity.HIGH, "Web")
    listed = assets.parse_inventory(
        _write(tmp_path, "b.yml", "- {hostname: x, criticality: low}\n")
    )
    assert [a.hostname for a in listed[0]] == ["x"]


@pytest.mark.parametrize(
    ("name", "text", "message"),
    [
        ("a.csv", "hostname,criticality\nsrv,urgente\n", "Activo 1: criticality"),
        ("a.csv", "hostname,criticality\nsrv,low\nSRV,high\n", "Activo 2: srv está repetido"),
        ("a.csv", "hostname,criticality,color\nsrv,low,rojo\n", "Activo 1: color"),
        ("a.csv", "hostname,criticality,ip\nsrv,low,no-es-ip\n", "Activo 1: ip"),
        ("a.csv", "hostname,criticality\n", "no tiene activos"),
        ("a.yaml", "hostname: srv\n", "lista de activos"),
        ("a.json", "[]", ".csv, .yaml o .yml"),
    ],
)
def test_parse_rejects_bad_inventories(tmp_path, name, text, message):
    with pytest.raises(ValueError, match=message):
        assets.parse_inventory(_write(tmp_path, name, text))


# --- Con PostgreSQL ---


def test_import_inserts_then_updates(conn, tmp_path):
    assert assets.import_inventory(conn, _write(tmp_path, "a.csv", CSV)) == (2, 0)
    again = "hostname,criticality\nsrv,medium\nnuevo,low\n"
    assert assets.import_inventory(conn, _write(tmp_path, "b.csv", again)) == (1, 1)
    srv = assets.find(conn, "SRV")
    assert srv.criticality == Severity.MEDIUM and srv.ip is None  # la fila nueva lo reemplaza
    assert assets.find(conn, "no-existe") is None
    assert {"srv", "pc-01", "nuevo"} <= {a.hostname for a in assets.list_assets(conn)}


def test_investigation_uses_the_inventory(conn, tmp_path):
    assets.import_inventory(conn, _write(tmp_path, "a.csv", CSV))
    case_id = _analyzed(conn, tmp_path / "caso")

    context = next(e for e in ledger.entries(conn, case_id) if e.entry_type == "asset_context")
    assert context.content["asset"]["criticality"] == "critical"
    view = review.review_summary(conn, case_id)
    assert 'asset.criticality == "critical"' in view.escalation_reasons
    # Hay criticidad; la severidad aún necesita el impacto observado (matriz del diseño §5.6).
    assert "Severidad sin determinar: falta la criticidad del activo" not in (
        view.assessment.limitations
    )
    assert "Severidad sin determinar: falta evidencia del impacto observado" in (
        view.assessment.limitations
    )

    report = json.loads(reports.export_incident_report_json(conn, case_id))
    assert report["affected_assets"] == [{"identifier": "srv", "criticality": "critical"}]
    assert report["executive_summary"]["affected_assets"] == ["srv"]
    assert "inventario confirmado" not in json.dumps(report, ensure_ascii=False)

    # Actualizar el inventario no cambia un caso ya investigado.
    assets.import_inventory(conn, _write(tmp_path, "b.csv", "hostname,criticality\nsrv,low\n"))
    report = json.loads(reports.export_incident_report_json(conn, case_id))
    assert report["affected_assets"][0]["criticality"] == "critical"


def test_alert_cannot_bring_its_own_criticality(conn, tmp_path):
    # srv no está en el inventario de esta prueba.
    case_id = _analyzed(conn, tmp_path, asset={"criticality": "high"})
    view = review.review_summary(conn, case_id)
    assert not any(r.startswith("asset.") for r in view.escalation_reasons)
    assert "Severidad sin determinar: falta la criticidad del activo" in view.assessment.limitations
    assert all(e.entry_type != "asset_context" for e in ledger.entries(conn, case_id))
    report = json.loads(reports.export_incident_report_json(conn, case_id))
    assert report["affected_assets"] == []
    assert "inventario confirmado" in json.dumps(report, ensure_ascii=False)


def test_cli_imports_and_lists(conn, tmp_path, monkeypatch):
    ws = _Workspace(conn, ArtifactStore(tmp_path / "s"))
    monkeypatch.setattr(workspace.Workspace, "from_env", classmethod(lambda cls: ws))
    monkeypatch.setattr(cli_main.console, "width", 200)

    result = runner.invoke(app, ["assets", "import", str(_write(tmp_path, "a.csv", CSV))])
    assert result.exit_code == 0, result.output
    assert "2 activos nuevos, 0 actualizados" in result.stdout
    listed = runner.invoke(app, ["assets", "list"])
    assert "Bastión SSH" in listed.stdout and "critical" in listed.stdout
    data = json.loads(runner.invoke(app, ["assets", "list", "--json"]).stdout)
    assert next(a for a in data if a["hostname"] == "srv")["criticality"] == "critical"

    bad = runner.invoke(app, ["assets", "import", str(_write(tmp_path, "b.csv", "x,y\n1,2\n"))])
    assert bad.exit_code == 2 and "Activo 1" in bad.stdout
