from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from pydantic import BaseModel, ConfigDict, ValidationError

from vigil_investigate.core import states
from vigil_investigate.core.limits import (
    CaseUsage,
    LimitExceeded,
    Limits,
    exceeded,
    usage_from_entries,
)
from vigil_investigate.core.model_calls import call_model
from vigil_investigate.core.tools import ToolRegistry, ToolRunner
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.domain.models import LedgerEntry, ToolStatus
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.llm.base import LLMError, LLMResponse, Message, Usage
from vigil_investigate.storage.tables import tool_run
from vigil_investigate.tools.contract import ToolOutput, ToolSpec

SHA = "0" * 64


class EchoIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str


class EchoOut(BaseModel):
    text: str


def echo(args, ctx):
    return ToolOutput(status="ok", data=EchoOut(text=args.text))


def _spec():
    return ToolSpec(
        name="test.echo",
        version="1",
        description="prueba",
        permission="read",
        input_model=EchoIn,
        output_model=EchoOut,
        timeout_s=5,
    )


def _entry(entry_type, **content):
    return LedgerEntry(
        investigation_id="INC-1",
        seq=1,
        entry_type=entry_type,
        content=content,
        content_hash=SHA,
        prev_hash=None,
        entry_hash=SHA,
        created_at=datetime.now(UTC),
    )


# --- Sin base de datos ---


def test_defaults_are_the_design_values(monkeypatch):
    monkeypatch.delenv("VIGIL_MAX_TOOL_CALLS", raising=False)
    monkeypatch.delenv("VIGIL_MAX_TOKENS", raising=False)
    assert Limits.from_env() == Limits(max_tool_calls=30, max_tokens=200_000)


def test_limits_from_env(monkeypatch):
    monkeypatch.setenv("VIGIL_MAX_TOOL_CALLS", "5")
    monkeypatch.setenv("VIGIL_MAX_TOKENS", "1000")
    assert Limits.from_env() == Limits(max_tool_calls=5, max_tokens=1000)
    monkeypatch.setenv("VIGIL_MAX_TOKENS", "mucho")
    with pytest.raises(ValueError, match="VIGIL_MAX_TOKENS"):
        Limits.from_env()
    monkeypatch.setenv("VIGIL_MAX_TOKENS", "0")
    with pytest.raises(ValidationError):
        Limits.from_env()


def test_usage_counts_tool_calls_and_tokens():
    entries = [
        _entry("case_created"),
        _entry("tool_run", tool="artifact.describe"),
        _entry("tool_rejected", tool="no.existe"),  # un LLM que insiste también gasta el límite
        _entry("llm_call", status="ok", input_tokens=100, output_tokens=20),
        _entry("llm_call", status="error", error="429"),
        _entry("llm_call", status="ok", input_tokens=50, output_tokens=None),
    ]
    assert usage_from_entries(entries) == CaseUsage(tool_calls=2, tokens=170)


def test_exceeded_messages():
    limits = Limits(max_tool_calls=2, max_tokens=100)
    assert exceeded(CaseUsage(tool_calls=1, tokens=99), limits, "tool") is None
    assert exceeded(CaseUsage(tool_calls=1, tokens=99), limits, "tokens") is None
    assert exceeded(CaseUsage(tool_calls=2), limits, "tool") == (
        "límite de llamadas a herramientas agotado (2/2)"
    )
    assert (
        exceeded(CaseUsage(tokens=150), limits, "tokens")
        == "presupuesto de tokens agotado (150/100)"
    )


# --- Con PostgreSQL ---


def _collecting_case(conn):
    case = states.create(conn)
    states.transition(conn, case.id, S.PLANIFICADA)
    states.transition(conn, case.id, S.RECOLECTANDO)
    return case.id


def test_tool_limit_rejects_and_pauses_the_case(conn, tmp_path):
    case_id = _collecting_case(conn)
    registry = ToolRegistry()
    registry.register(_spec(), echo)
    runner = ToolRunner(registry, ArtifactStore(tmp_path), limits=Limits(max_tool_calls=2))

    assert runner.run(conn, case_id, "test.echo", {"text": "uno"}).status is ToolStatus.OK
    assert runner.run(conn, case_id, "no.existe", {}).tool_run_id is None  # cuenta igual
    blocked = runner.run(conn, case_id, "test.echo", {"text": "tres"})

    assert blocked.tool_run_id is None and blocked.status is ToolStatus.ERROR
    assert "límite de llamadas a herramientas agotado (2/2)" in blocked.limitations[0]
    runs = conn.execute(sa.select(sa.func.count()).where(tool_run.c.investigation_id == case_id))
    assert runs.scalar_one() == 1  # la tercera no se ejecutó
    case, reason = states.resume(conn, case_id)
    assert case.state is S.ESPERANDO_ANALISTA and "agotado (2/2)" in reason
    assert ledger.verify_chain(ledger.entries(conn, case_id)) == []

    # Ya en espera: sigue rechazando, sin intentar otra transición.
    assert runner.run(conn, case_id, "test.echo", {"text": "cuatro"}).tool_run_id is None
    assert states.get(conn, case_id).state is S.ESPERANDO_ANALISTA


class _Counting:
    name, model = "fijo", "modelo-x"
    remote = False  # falso en proceso: la política local del caso lo admite

    def __init__(self):
        self.calls = 0

    def complete(self, messages, tools=(), response_schema=None):
        self.calls += 1
        return LLMResponse(
            provider="fijo",
            model="modelo-x",
            content="ok",
            usage=Usage(input_tokens=80, output_tokens=40),
        )


def test_token_budget_blocks_the_model_call(conn):
    case_id = _collecting_case(conn)
    provider = _Counting()
    limits = Limits(max_tokens=100)
    messages = [Message(role="user", content="hola")]

    call_model(conn, provider, case_id, "v1", messages, limits=limits)  # 120 tokens: se pasa
    with pytest.raises(LimitExceeded, match=r"presupuesto de tokens agotado \(120/100\)") as e:
        call_model(conn, provider, case_id, "v1", messages, limits=limits)
    assert isinstance(e.value, LLMError)  # quien maneje fallos del LLM también maneja este

    assert provider.calls == 1  # la segunda no salió al proveedor
    last = ledger.entries(conn, case_id)[-1]
    assert last.entry_type == "state_changed" and last.content["to"] == "ESPERANDO_ANALISTA"
    blocked = [
        e.content
        for e in ledger.entries(conn, case_id)
        if e.entry_type == "llm_call" and e.content["status"] == "blocked"
    ]
    assert len(blocked) == 1 and blocked[0]["provider"] == "fijo"


def test_case_not_in_collection_is_not_moved(conn, tmp_path):
    case = states.create(conn)  # RECIBIDA: el agente no puede pasar a ESPERANDO_ANALISTA
    registry = ToolRegistry()
    registry.register(_spec(), echo)
    runner = ToolRunner(registry, ArtifactStore(tmp_path), limits=Limits(max_tool_calls=1))
    runner.run(conn, case.id, "test.echo", {"text": "uno"})
    assert runner.run(conn, case.id, "test.echo", {"text": "dos"}).tool_run_id is None
    assert states.get(conn, case.id).state is S.RECIBIDA
