import io
import time
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from pydantic import BaseModel, ConfigDict, ValidationError

from vigil_investigate.core.tools import (
    MAX_ITEMS,
    MAX_STR,
    MAX_SUMMARY_BYTES,
    ToolRegistry,
    ToolRunner,
    bound_summary,
)
from vigil_investigate.domain.models import ToolStatus
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import artifact, evidence, tool_run
from vigil_investigate.tools.contract import ToolOutput, ToolSpec

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)


class EchoIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str


class EchoOut(BaseModel):
    text: str
    length: int


class ReadIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifact_id: str


def _spec(name="test.echo", permission="read", input_model=EchoIn, timeout_s=5):
    return ToolSpec(
        name=name,
        version="1",
        description="prueba",
        permission=permission,
        input_model=input_model,
        output_model=EchoOut,
        timeout_s=timeout_s,
    )


def echo(args, ctx):
    return ToolOutput(
        status="ok",
        data=EchoOut(text=args.text, length=len(args.text)),
        summary={"length": len(args.text), "words": args.text.split()},
    )


def read_artifact(args, ctx):
    with ctx.open_artifact(args.artifact_id) as f:
        text = f.read().decode()
    return ToolOutput(status="ok", data=EchoOut(text=text, length=len(text)))


def _runner(tmp_path, *tools, allowed=frozenset({"read"})):
    registry = ToolRegistry()
    for spec, fn in tools:
        registry.register(spec, fn)
    return ToolRunner(registry, ArtifactStore(tmp_path), allowed)


# --- Registro y contrato ---


def test_restricted_tools_cannot_be_registered():
    with pytest.raises(ValueError, match="restricted"):
        ToolRegistry().register(_spec(permission="restricted"), echo)


def test_duplicate_names_rejected():
    registry = ToolRegistry()
    registry.register(_spec(), echo)
    with pytest.raises(ValueError, match="ya está registrada"):
        registry.register(_spec(), echo)


def test_input_model_must_forbid_extra_fields():
    class Loose(BaseModel):
        text: str

    with pytest.raises(ValueError, match="extra='forbid'"):
        ToolRegistry().register(_spec(input_model=Loose), echo)


@pytest.mark.parametrize("name", ["Logs.Query", "logs query", "logs..query", "1logs"])
def test_tool_names_are_validated(name):
    with pytest.raises(ValidationError):
        _spec(name=name)


# --- Resumen acotado ---


def test_small_summary_is_unchanged():
    assert bound_summary({"count": 3, "ips": ["203.0.113.7"]}) == (
        {"count": 3, "ips": ["203.0.113.7"]},
        False,
    )


def test_long_lists_and_strings_are_cut():
    summary, cut = bound_summary({"lines": ["x" * 1000] * 50})
    assert cut
    assert len(summary["lines"]) == MAX_ITEMS
    assert summary["lines"][0] == "x" * MAX_STR + "…"


def test_oversized_summary_is_omitted():
    summary, cut = bound_summary({f"k{i}": "y" * MAX_STR for i in range(40)})
    assert cut and "omitido" in summary
    assert str(MAX_SUMMARY_BYTES) in summary["omitido"]


# --- Ejecución sin base de datos ---


def _execute(tmp_path, fn, timeout_s=5):
    runner = _runner(tmp_path)
    return runner._execute(_spec(timeout_s=timeout_s), fn, EchoIn(text="a"), None)


def test_timeout_is_reported(tmp_path):
    def slow(args, ctx):
        time.sleep(3)

    out = _execute(tmp_path, slow, timeout_s=1)
    assert out.status is ToolStatus.ERROR
    assert out.limitations == ["superó el tiempo máximo de 1 s"]


def test_exception_is_reported_without_details(tmp_path):
    def boom(args, ctx):
        raise RuntimeError("detalle interno /etc/secreto")

    out = _execute(tmp_path, boom)
    assert out.limitations == ["la herramienta falló (RuntimeError)"]


def test_wrong_output_model_is_rejected(tmp_path):
    out = _execute(tmp_path, lambda a, c: ToolOutput(status="ok", data=EchoIn(text="x")))
    assert out.status is ToolStatus.ERROR and "EchoOut" in out.limitations[0]


def test_float_output_is_rejected(tmp_path):
    class Scored(EchoOut):
        score: float

    out = _execute(
        tmp_path, lambda a, c: ToolOutput(status="ok", data=Scored(text="x", length=1, score=0.5))
    )
    assert out.limitations == ["la salida contiene floats; usa enteros o texto"]


# --- Ejecución con PostgreSQL ---


def _ledger_types(conn):
    return [e.entry_type for e in ledger.entries(conn, CASE_ID)]


def test_successful_run_leaves_verifiable_evidence(conn, tmp_path):
    runner = _runner(tmp_path, (_spec(), echo))
    result = runner.run(conn, CASE_ID, "test.echo", {"text": "fallo de acceso"})

    assert result.status is ToolStatus.OK
    assert result.summary == {"length": 15, "words": ["fallo", "de", "acceso"]}
    [ev_id] = result.evidence_ids

    run = conn.execute(sa.select(tool_run).where(tool_run.c.id == result.tool_run_id)).one()
    assert (run.status, run.arguments) == ("ok", {"text": "fallo de acceso"})
    assert run.finished_at is not None
    ev = conn.execute(sa.select(evidence).where(evidence.c.id == ev_id)).one()
    assert ev.content == {"text": "fallo de acceso", "length": 15}

    entries = ledger.entries(conn, CASE_ID)
    assert ledger.verify_chain(entries) == []
    assert entries[-1].content["evidence"] == [{"id": ev_id, "sha256": ev.sha256}]


def test_tool_reads_only_its_case_artifacts(conn, tmp_path):
    runner = _runner(tmp_path, (_spec(name="test.read", input_model=ReadIn), read_artifact))
    sha, size = runner.store.put(io.BytesIO(b"4625 jperez"))
    conn.execute(
        sa.insert(artifact).values(
            id="ART-1",
            investigation_id=CASE_ID,
            sha256=sha,
            name="a.log",
            size_bytes=size,
            media_type="text/plain",
            added_at=datetime.now(UTC),
        )
    )
    ok = runner.run(conn, CASE_ID, "test.read", {"artifact_id": "ART-1"})
    assert ok.status is ToolStatus.OK
    other = runner.run(conn, CASE_ID, "test.read", {"artifact_id": "ART-DE-OTRO-CASO"})
    assert other.status is ToolStatus.ERROR
    assert other.limitations == ["la herramienta falló (LookupError)"]


def test_unregistered_tool_is_rejected_and_logged(conn, tmp_path):
    result = _runner(tmp_path).run(conn, CASE_ID, "endpoint.isolate", {"host": "DC01"})
    assert (result.status, result.tool_run_id) == (ToolStatus.ERROR, None)
    assert result.limitations == ["Llamada rechazada: herramienta no registrada"]
    assert _ledger_types(conn) == ["tool_rejected"]


def test_permission_not_allowed_is_rejected(conn, tmp_path):
    runner = _runner(tmp_path, (_spec(name="report.write", permission="write"), echo))
    result = runner.run(conn, CASE_ID, "report.write", {"text": "x"})
    assert result.limitations == ["Llamada rechazada: permiso write no autorizado"]
    assert conn.execute(sa.select(sa.func.count()).select_from(tool_run)).scalar() == 0


def test_invalid_arguments_are_rejected(conn, tmp_path):
    runner = _runner(tmp_path, (_spec(), echo))
    result = runner.run(conn, CASE_ID, "test.echo", {"text": "x", "path": "/etc/passwd"})
    assert result.status is ToolStatus.ERROR
    assert "argumentos no válidos: path" in result.limitations[0]


def test_failed_run_is_recorded_without_evidence(conn, tmp_path):
    def boom(args, ctx):
        raise RuntimeError

    result = _runner(tmp_path, (_spec(), boom)).run(conn, CASE_ID, "test.echo", {"text": "x"})
    assert result.status is ToolStatus.ERROR and result.evidence_ids == []
    run = conn.execute(sa.select(tool_run).where(tool_run.c.id == result.tool_run_id)).one()
    assert run.status == "error"
    assert _ledger_types(conn) == ["tool_run"]
