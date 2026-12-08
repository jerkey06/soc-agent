import json
import re
import stat
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from soc_agent.app import cases, workspace
from soc_agent.cli import main as cli_main
from soc_agent.cli.main import app
from soc_agent.core import states
from soc_agent.domain.models import Investigation
from soc_agent.evidence.store import ArtifactStore
from soc_agent.storage.tables import investigation, ledger_entry

runner = CliRunner()
PCAP = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 16


class FakeWorkspace:
    """Workspace sobre una conexión ya abierta: cada transacción es un savepoint, así que
    lo que confirma la CLI se deshace con el fixture conn."""

    def __init__(self, conn, store):
        self.conn = conn
        self.store = store

    @contextmanager
    def transaction(self):
        with self.conn.begin_nested():
            yield self.conn

    def close(self):
        pass


def _use(monkeypatch, ws):
    monkeypatch.setattr(workspace.Workspace, "from_env", classmethod(lambda cls: ws))
    monkeypatch.setattr(cli_main.console, "width", 200)  # sin cortes de línea en las aserciones


def _session(lines):
    return runner.invoke(app, [], input="".join(f"{line}\n" for line in lines))


# --- Sin base de datos ---


def test_session_without_config_exits_2(monkeypatch):
    monkeypatch.delenv("SOC_DATABASE_URL", raising=False)
    res = runner.invoke(app, [])
    assert res.exit_code == 2
    assert "SOC_DATABASE_URL" in res.output


def test_session_commands_without_case(monkeypatch, tmp_path):
    _use(monkeypatch, FakeWorkspace(None, ArtifactStore(tmp_path)))
    res = _session(["hola", "/ayuda", "/inventado", "/adjuntar x.pcap", "/estado", "/salir"])
    assert res.exit_code == 0
    assert "llega con H1-11" in res.output
    assert "/adjuntar <ruta>" in res.output
    assert "Comando desconocido: /inventado" in res.output
    assert res.output.count("No hay un caso abierto") == 2


def test_session_ends_on_eof(monkeypatch, tmp_path):
    _use(monkeypatch, FakeWorkspace(None, ArtifactStore(tmp_path)))
    assert runner.invoke(app, [], input="").exit_code == 0


def test_cases_json(monkeypatch, tmp_path):
    now = datetime(2026, 12, 8, tzinfo=UTC)
    items = [Investigation(id="INC-00002", analyst="ana", created_at=now, updated_at=now)]
    _use(monkeypatch, FakeWorkspace(None, ArtifactStore(tmp_path)))
    monkeypatch.setattr(cases, "list_cases", lambda conn, limit=50: items[:limit])

    @contextmanager
    def no_db(self):
        yield None

    monkeypatch.setattr(FakeWorkspace, "transaction", no_db)
    res = runner.invoke(app, ["cases", "--json"])
    assert res.exit_code == 0
    first = json.loads(res.output)[0]
    assert (first["id"], first["state"], first["analyst"]) == ("INC-00002", "RECIBIDA", "ana")
    assert "INC-00002" in runner.invoke(app, ["cases"]).output


# --- Con PostgreSQL ---


def test_exit_criterion_session_creates_case_and_verifies(conn, monkeypatch, tmp_path):
    """Criterio de salida de H1: soc crea un caso, ejecuta artifact.describe sobre un
    archivo, la evidencia queda en el ledger y verify la valida; alterar el archivo o una
    fila del ledger hace fallar verify."""
    store = ArtifactStore(tmp_path / "store")
    _use(monkeypatch, FakeWorkspace(conn, store))
    sample = tmp_path / "captura.pcap"
    sample.write_bytes(PCAP)
    monkeypatch.setenv("SOC_ANALYST", "ana")

    res = _session(["/nuevo", f"/adjuntar {sample}", "/estado", "/verificar", "/salir"])
    assert res.exit_code == 0, res.output
    case_id = re.search(r"Caso (INC-\d{5}) creado", res.output).group(1)
    assert "artifact.describe → ok" in res.output
    assert "detected_type: pcap" in res.output
    assert re.search(r"evidencia EV-[0-9a-f]{12}", res.output)
    assert re.search(r"TR-[0-9a-f]{12} artifact\.describe: ok → EV-", res.output)
    # case_created, artifact_added y tool_run
    assert f"{case_id}: íntegro (3 entradas del ledger, 1 artefactos)" in res.output

    listed = runner.invoke(app, ["cases", "--json"])
    assert case_id in [c["id"] for c in json.loads(listed.output)]

    # Adjuntar otra vez el mismo archivo no duplica el original.
    again = _session([f"/abrir {case_id}", f"/adjuntar {sample}", "/estado"])
    assert again.output.count("original ART-") == 1

    sha = conn.execute(
        sa.text("select sha256 from artifact where investigation_id = :c"), {"c": case_id}
    ).scalar_one()
    path = store.root / sha[:2] / sha
    path.chmod(stat.S_IREAD | stat.S_IWRITE)
    path.write_bytes(PCAP + b"x")
    broken = _session([f"/abrir {case_id}", "/verificar"])
    assert "no coincide con su SHA-256" in broken.output

    path.write_bytes(PCAP)
    conn.execute(
        sa.update(ledger_entry)
        .where(ledger_entry.c.investigation_id == case_id, ledger_entry.c.seq == 2)
        .values(content={"artifact_id": "ART-otro"})
    )
    broken = _session([f"/abrir {case_id}", "/verificar"])
    assert "entrada 2: el contenido no coincide con content_hash" in broken.output


def test_closed_case_rejects_artifacts(conn, monkeypatch, tmp_path):
    case = states.create(conn)
    conn.execute(
        sa.update(investigation).where(investigation.c.id == case.id).values(state="CERRADA")
    )
    sample = tmp_path / "a.txt"
    sample.write_text("hola")
    with pytest.raises(ValueError, match="ya no admite cambios"):
        cases.add_artifact(conn, ArtifactStore(tmp_path / "s"), case.id, sample)
