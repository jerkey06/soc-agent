import io
import json
import stat
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from vigil_investigate.app import verify as verify_app
from vigil_investigate.app.verify import VerifyReport, verify_case
from vigil_investigate.cli.main import app
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import artifact, ledger_entry

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
DATA = b"<Event><EventID>4625</EventID></Event>"


def _tamper(store: ArtifactStore, sha: str, data: bytes) -> None:
    path = store.root / sha[:2] / sha
    path.chmod(stat.S_IREAD | stat.S_IWRITE)
    path.write_bytes(data)


# --- Almacén ---


def test_store_verify_detects_altered_original(tmp_path):
    store = ArtifactStore(tmp_path)
    sha, _ = store.put(io.BytesIO(DATA))
    assert store.verify(sha)
    _tamper(store, sha, DATA + b" ")
    assert not store.verify(sha)


# --- CLI (sin base de datos) ---

runner = CliRunner()


def _fake(monkeypatch, result):
    def fake_verify(case_id):
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(verify_app, "verify", fake_verify)


def test_cli_ok(monkeypatch):
    _fake(monkeypatch, VerifyReport(case_id="INC-1", ledger_entries=3, artifacts=1, problems=[]))
    res = runner.invoke(app, ["verify", "INC-1"])
    assert res.exit_code == 0
    assert "INC-1: íntegro (3 entradas del ledger, 1 artefactos)" in res.output


def test_cli_problems_exit_1(monkeypatch):
    report = VerifyReport(case_id="INC-1", ledger_entries=3, artifacts=1, problems=["a", "b"])
    _fake(monkeypatch, report)
    res = runner.invoke(app, ["verify", "INC-1"])
    assert res.exit_code == 1
    assert "2 problema(s)" in res.output and "  - b" in res.output


def test_cli_json(monkeypatch):
    _fake(monkeypatch, VerifyReport(case_id="INC-1", ledger_entries=0, artifacts=0, problems=["x"]))
    res = runner.invoke(app, ["verify", "INC-1", "--json"])
    assert res.exit_code == 1
    assert json.loads(res.output)["problems"] == ["x"]


def test_cli_unknown_case_exit_2(monkeypatch):
    _fake(monkeypatch, LookupError("No existe el caso INC-9"))
    res = runner.invoke(app, ["verify", "INC-9"])
    assert res.exit_code == 2
    assert "No existe el caso INC-9" in res.output


# --- Caso de uso (con PostgreSQL) ---


@pytest.fixture
def case(conn, tmp_path):
    """El caso de prueba con un artefacto guardado y registrado en el ledger."""
    store = ArtifactStore(tmp_path)
    sha, size = store.put(io.BytesIO(DATA))
    conn.execute(
        sa.insert(artifact).values(
            id="ART-1",
            investigation_id=CASE_ID,
            sha256=sha,
            name="security.evtx",
            size_bytes=size,
            media_type="application/x-evtx",
            added_at=datetime.now(UTC),
        )
    )
    ledger.append(conn, CASE_ID, "artifact_added", {"artifact_id": "ART-1", "sha256": sha})
    return conn, store, sha


def test_intact_case(case):
    conn, store, _ = case
    report = verify_case(conn, store, CASE_ID)
    assert report.ok and (report.ledger_entries, report.artifacts) == (1, 1)


def test_altered_ledger_is_reported(case):
    conn, store, _ = case
    conn.execute(sa.update(ledger_entry).values(content={"artifact_id": "ART-2"}))  # como dueño
    assert verify_case(conn, store, CASE_ID).problems == [
        "ledger, entrada 1: el contenido no coincide con content_hash"
    ]


def test_altered_original_is_reported(case):
    conn, store, sha = case
    _tamper(store, sha, b"otro contenido")
    assert verify_case(conn, store, CASE_ID).problems == [
        "artefacto ART-1 (security.evtx): el original no coincide con su SHA-256"
    ]


def test_missing_original_is_reported(case, tmp_path):
    conn, _, _ = case
    assert verify_case(conn, ArtifactStore(tmp_path / "vacio"), CASE_ID).problems == [
        "artefacto ART-1 (security.evtx): falta el original en el almacén"
    ]


def test_unknown_case(conn, tmp_path):
    with pytest.raises(LookupError):
        verify_case(conn, ArtifactStore(tmp_path), "INC-NO-EXISTE")
