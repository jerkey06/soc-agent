"""Registro de correcciones del analista: vigil corrections (H5-08), con datos sintéticos."""

import json
from datetime import UTC, datetime

import sqlalchemy as sa
from test_review import _analyzed, _Workspace
from typer.testing import CliRunner

from vigil_investigate.app import corrections, review, workspace
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import ledger_entry

runner = CliRunner()


def _record(case_id, rule, changes):
    return corrections.CorrectionRecord(
        case_id=case_id,
        seq=9,
        created_at=datetime(2026, 12, 9, tzinfo=UTC),
        analyst="marta",
        rule=rule,
        reason="motivo",
        changes={f: corrections.Change(before=b, after=a) for f, (b, a) in changes.items()},
    )


def test_patterns_group_equal_changes_of_the_same_rule():
    found = corrections.patterns([
        _record("INC-00001", "r1", {"classification": ("inconclusive", "true_positive")}),
        _record("INC-00002", "r1", {"classification": ("inconclusive", "true_positive"),
                                    "severity": (None, "high")}),
        _record("INC-00003", "r2", {"classification": ("inconclusive", "true_positive")}),
    ])  # fmt: skip
    assert [(p.rule, p.field, p.count, p.cases) for p in found] == [
        ("r1", "classification", 2, ["INC-00001", "INC-00002"]),
        ("r1", "severity", 1, ["INC-00002"]),
        ("r2", "classification", 1, ["INC-00003"]),
    ]


def _correct(conn, case_id, analyst, reason, **fields):
    review.correct_case(conn, case_id, analyst, review.Correction(reason=reason, **fields))


def _ledger_size(conn):
    return conn.execute(sa.select(sa.func.count()).select_from(ledger_entry)).scalar_one()


def test_list_and_filter_corrections(conn, tmp_path):
    a, b = _analyzed(conn, tmp_path / "a"), _analyzed(conn, tmp_path / "b")
    _correct(conn, a, "marta", "Acceso real", classification="true_positive")
    _correct(conn, b, "luis", "Acceso real", classification="true_positive", severity="high")
    rule = review.review_summary(conn, a).assessment.rule

    before = _ledger_size(conn)
    records = corrections.list_corrections(conn)
    assert _ledger_size(conn) == before  # solo consulta
    mine = [r for r in records if r.case_id in (a, b)]
    assert [r.case_id for r in mine] == [b, a]  # la más reciente primero
    assert mine[1].rule == rule and mine[1].reason == "Acceso real"
    assert mine[1].changes["classification"] == corrections.Change(
        before="inconclusive", after="true_positive"
    )
    assert set(mine[0].changes) == {"classification", "severity"}

    assert [r.case_id for r in corrections.list_corrections(conn, case_id=a)] == [a]
    assert {r.analyst for r in corrections.list_corrections(conn, analyst="luis")} == {"luis"}
    assert corrections.list_corrections(conn, rule="no-existe") == []
    assert {r.case_id for r in corrections.list_corrections(conn, rule=rule)} >= {a, b}

    top = corrections.patterns(corrections.list_corrections(conn, rule=rule))[0]
    assert (top.field, top.count) == ("classification", 2) and {a, b} <= set(top.cases)


def test_cli_lists_corrections_and_patterns(conn, tmp_path, monkeypatch):
    a, b = _analyzed(conn, tmp_path / "a"), _analyzed(conn, tmp_path / "b")
    _correct(conn, a, "marta", "Acceso real", classification="true_positive")
    _correct(conn, b, "marta", "Acceso real", classification="true_positive")
    ws = _Workspace(conn, ArtifactStore(tmp_path / "s"))
    monkeypatch.setattr(workspace.Workspace, "from_env", classmethod(lambda cls: ws))
    monkeypatch.setattr(cli_main.console, "width", 250)

    shown = runner.invoke(app, ["corrections", "--analista", "marta"])
    assert shown.exit_code == 0, shown.output
    assert "classification: inconclusive → true_positive" in shown.stdout
    assert "Patrones recurrentes" in shown.stdout and "2×" in shown.stdout

    data = json.loads(runner.invoke(app, ["corrections", "--caso", a, "--json"]).stdout)
    assert [c["case_id"] for c in data["corrections"]] == [a]
    assert data["patterns"][0]["count"] == 1

    empty = runner.invoke(app, ["corrections", "--regla", "no-existe"])
    assert empty.exit_code == 0 and "No hay correcciones" in empty.stdout
