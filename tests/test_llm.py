import json

import pytest
from pydantic import BaseModel, ConfigDict
from typer.testing import CliRunner

from vigil_investigate.app import models
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.core.model_calls import call_model
from vigil_investigate.evidence import ledger
from vigil_investigate.llm import provider_from_env
from vigil_investigate.llm.base import (
    LLMError,
    LLMOutputError,
    LLMResponse,
    Message,
    ToolCall,
    ToolDef,
    Usage,
    request_key,
)
from vigil_investigate.llm.openrouter import OpenRouterProvider
from vigil_investigate.llm.recorded import RecordingProvider, ReplayProvider

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
# Valor ficticio. Ni "key" ni "token" en el nombre: el escáner de secretos de la CI
# marca cualquier variable así con una cadena larga.
FAKE = "valor-ficticio-proveedor"
DESCRIBE = ToolDef(
    name="artifact.describe",
    description="Describe un original",
    parameters={"type": "object", "properties": {"artifact_id": {"type": "string"}}},
)


class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim: str
    evidence_ids: list[str]


def _ok(message, **extra):
    return {
        "id": "gen-1",
        "model": "openai/gpt-4o-mini",
        "provider": "OpenAI",
        "choices": [{"message": message, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 120, "completion_tokens": 30, "cost": 0.000123},
        **extra,
    }


class FakePost:
    def __init__(self, status=200, body=None, raw=None):
        self.status, self.raw = status, raw if raw is not None else json.dumps(body).encode()
        self.calls = []

    def __call__(self, url, headers, body, timeout):
        self.calls.append((url, headers, json.loads(body), timeout))
        return self.status, self.raw


def _provider(post):
    return OpenRouterProvider(FAKE, "openai/gpt-4o-mini", post=post)


# --- Adaptador OpenRouter ---


def test_request_shape_with_tools_and_history():
    post = FakePost(body=_ok({"role": "assistant", "content": "hola"}))
    history = [
        Message(role="system", content="Eres un analista"),
        Message(role="user", content="Describe ART-1"),
        Message(
            role="assistant",
            tool_calls=[
                ToolCall(id="c1", name="artifact.describe", arguments={"artifact_id": "ART-1"})
            ],
        ),
        Message(role="tool", tool_call_id="c1", content='{"detected_type": "pcap"}'),
    ]
    _provider(post).complete(history, [DESCRIBE])
    url, headers, body, _ = post.calls[0]
    assert url == "https://openrouter.ai/api/v1/chat/completions"
    assert headers["X-Title"] == "VIGIL"
    assert headers["Authorization"] == f"Bearer {FAKE}"
    assert body["model"] == "openai/gpt-4o-mini"
    assert body["messages"][2]["tool_calls"][0]["function"] == {
        "name": "artifact.describe",
        "arguments": '{"artifact_id": "ART-1"}',
    }
    assert body["messages"][3] == {
        "role": "tool",
        "content": '{"detected_type": "pcap"}',
        "tool_call_id": "c1",
    }
    assert body["tools"][0] == {"type": "function", "function": DESCRIBE.model_dump()}
    assert body["provider"] == {"require_parameters": True}
    assert "response_format" not in body
    assert "max_tokens" not in body
    assert "temperature" not in body


def test_provider_sends_configured_decoding_parameters():
    post = FakePost(body=_ok({"role": "assistant", "content": "hola"}))
    provider = OpenRouterProvider(
        FAKE, "openai/gpt-4o-mini", max_tokens=96, temperature=0, post=post
    )
    provider.complete([Message(role="user", content="hola")])
    body = post.calls[0][2]
    assert body["max_tokens"] == 96 and body["temperature"] == 0


def test_parses_text_usage_cost_and_upstream():
    r = _provider(FakePost(body=_ok({"role": "assistant", "content": "hola"}))).complete(
        [Message(role="user", content="hola")]
    )
    assert (r.content, r.model, r.upstream_provider, r.finish_reason) == (
        "hola",
        "openai/gpt-4o-mini",
        "OpenAI",
        "stop",
    )
    assert r.usage == Usage(input_tokens=120, output_tokens=30, cost_micro=123)
    assert r.provider == "openrouter"


def test_parses_tool_calls():
    msg = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "c9",
                "type": "function",
                "function": {"name": "artifact.describe", "arguments": '{"artifact_id": "ART-2"}'},
            }
        ],
    }
    r = _provider(FakePost(body=_ok(msg))).complete([Message(role="user", content="x")], [DESCRIBE])
    assert r.tool_calls == [
        ToolCall(id="c9", name="artifact.describe", arguments={"artifact_id": "ART-2"})
    ]


@pytest.mark.parametrize("arguments", ["{no es json", "[1, 2]"])
def test_invalid_tool_arguments(arguments):
    msg = {
        "role": "assistant",
        "tool_calls": [
            {"id": "c", "function": {"name": "artifact.describe", "arguments": arguments}}
        ],
    }
    with pytest.raises(LLMOutputError):
        _provider(FakePost(body=_ok(msg))).complete([Message(role="user", content="x")], [DESCRIBE])


def test_structured_output_is_requested_and_validated():
    good = json.dumps({"claim": "214 fallos", "evidence_ids": ["EV-1"]})
    post = FakePost(body=_ok({"role": "assistant", "content": good}))
    r = _provider(post).complete([Message(role="user", content="x")], response_schema=Claim)
    fmt = post.calls[0][2]["response_format"]
    assert fmt["type"] == "json_schema" and fmt["json_schema"]["name"] == "Claim"
    assert fmt["json_schema"]["strict"] is True
    assert fmt["json_schema"]["schema"]["additionalProperties"] is False
    assert r.structured == {"claim": "214 fallos", "evidence_ids": ["EV-1"]}

    bad = _ok({"role": "assistant", "content": '{"claim": "sin evidencias"}'})
    with pytest.raises(LLMOutputError, match="Claim"):
        _provider(FakePost(body=bad)).complete(
            [Message(role="user", content="x")], response_schema=Claim
        )


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (
            401,
            {"error": {"code": 401, "message": "No auth credentials found"}},
            "HTTP 401: No auth",
        ),
        (200, {"error": {"code": 502, "message": "upstream caído"}}, "HTTP 200: upstream caído"),
        (200, {"choices": [{"error": {"message": "falló a mitad"}}]}, "falló a mitad"),
        (429, {"error": {}}, "HTTP 429: error sin detalle"),
        (200, {"choices": [{"finish_reason": "stop"}]}, "formato inesperado"),
    ],
)
def test_errors(status, body, expected):
    with pytest.raises(LLMError, match=expected) as e:
        _provider(FakePost(status, body)).complete([Message(role="user", content="x")])
    assert FAKE not in str(e.value)


def test_non_json_response():
    with pytest.raises(LLMError, match="sin JSON"):
        _provider(FakePost(502, raw=b"<html>Bad gateway</html>")).complete(
            [Message(role="user", content="x")]
        )


def test_repr_hides_key():
    assert FAKE not in repr(_provider(FakePost()))


# --- Configuración ---


def test_provider_from_env(monkeypatch):
    monkeypatch.delenv("VIGIL_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("VIGIL_LLM_MODEL", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(LLMError, match="VIGIL_LLM_MODEL"):
        provider_from_env()
    with pytest.raises(LLMError, match="OPENROUTER_API_KEY"):
        provider_from_env("anthropic/claude-sonnet-4")
    monkeypatch.setenv("OPENROUTER_API_KEY", FAKE)
    monkeypatch.setenv("VIGIL_LLM_MODEL", "openai/gpt-4o-mini")
    assert provider_from_env().model == "openai/gpt-4o-mini"
    assert provider_from_env("google/gemini-2.5-flash").model == "google/gemini-2.5-flash"
    monkeypatch.setenv("VIGIL_LLM_PROVIDER", "otro")
    with pytest.raises(LLMError, match="no soportado"):
        provider_from_env()


# --- Grabación ---


def test_record_then_replay(tmp_path):
    path = tmp_path / "grabacion.jsonl"
    first = [Message(role="user", content="uno")]
    second = [Message(role="user", content="dos")]
    post = FakePost(body=_ok({"role": "assistant", "content": "respuesta"}))
    recorder = RecordingProvider(_provider(post), path)
    recorder.complete(first)
    recorder.complete(first)
    recorder.complete(second, response_schema=None)

    replay = ReplayProvider(path)
    assert replay.complete(first).content == "respuesta"
    assert replay.complete(first).usage.cost_micro == 123
    assert replay.complete(second).model == "openai/gpt-4o-mini"
    with pytest.raises(LLMError, match="no hay respuesta grabada"):
        replay.complete(first)  # las dos grabadas ya se usaron
    with pytest.raises(LLMError, match="no hay respuesta grabada"):
        replay.complete(first, [DESCRIBE])  # otra petición: otra clave
    assert len(post.calls) == 3


def test_request_key_distinguishes_requests():
    base = [Message(role="user", content="x")]
    keys = {
        request_key(base),
        request_key([Message(role="user", content="y")]),
        request_key(base, [DESCRIBE]),
        request_key(base, response_schema=Claim),
    }
    assert len(keys) == 4


def test_invalid_recording_file(tmp_path):
    path = tmp_path / "mala.jsonl"
    path.write_text('{"key": "abc"}\n')
    with pytest.raises(ValueError, match="línea 1"):
        ReplayProvider(path)


# --- CLI ---


def test_cli_llm(monkeypatch):
    seen = {}

    def fake(text, model=None, system=None):
        seen.update(text=text, model=model, system=system)
        return LLMResponse(
            provider="openrouter",
            model="openai/gpt-4o-mini",
            upstream_provider="OpenAI",
            content="[red]hola[/red]",
            usage=Usage(input_tokens=10, output_tokens=2, cost_micro=1500),
        )

    monkeypatch.setattr(models, "try_model", fake)
    monkeypatch.setattr(cli_main.console, "width", 200)
    res = CliRunner().invoke(app, ["llm", "di hola", "--model", "openai/gpt-4o-mini"])
    assert res.exit_code == 0, res.output
    assert "[red]hola[/red]" in res.output  # sin interpretar el markup del modelo
    assert (
        "openrouter/openai/gpt-4o-mini vía OpenAI · 10 + 2 tokens · 0.001500 créditos" in res.output
    )
    assert seen == {"text": "di hola", "model": "openai/gpt-4o-mini", "system": None}

    as_json = CliRunner().invoke(app, ["llm", "di hola", "--json"])
    assert json.loads(as_json.output)["usage"]["cost_micro"] == 1500


def test_cli_llm_error_exit_2(monkeypatch):
    def fail(*a, **k):
        raise LLMError("Falta OPENROUTER_API_KEY")

    monkeypatch.setattr(models, "try_model", fail)
    res = CliRunner().invoke(app, ["llm", "hola"])
    assert res.exit_code == 2 and "Falta OPENROUTER_API_KEY" in res.output


# --- Con PostgreSQL ---


class _Fixed:
    name, model = "fijo", "modelo-x"
    remote = False  # falso en proceso: la política local del caso lo admite

    def __init__(self, result):
        self.result = result

    def complete(self, messages, tools=(), response_schema=None):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_call_model_records_ok_and_error_in_ledger(conn):
    ok = LLMResponse(
        provider="openrouter",
        model="openai/gpt-4o-mini",
        upstream_provider="OpenAI",
        content="hola",
        usage=Usage(input_tokens=100, output_tokens=20, cost_micro=50),
    )
    messages = [Message(role="user", content="hola")]
    assert call_model(conn, _Fixed(ok), CASE_ID, "triage-v1", messages) == ok
    with pytest.raises(LLMError):
        call_model(
            conn, _Fixed(LLMError("OpenRouter HTTP 429: rate")), CASE_ID, "triage-v1", messages
        )

    first, second = (e.content for e in ledger.entries(conn, CASE_ID))
    assert first["status"] == "ok" and first["prompt_version"] == "triage-v1"
    assert (first["input_tokens"], first["output_tokens"], first["cost_micro"]) == (100, 20, 50)
    assert first["request_sha256"] == request_key(messages)
    assert len(first["response_sha256"]) == 64
    assert second["status"] == "error" and "429" in second["error"]
    assert (second["provider"], second["model"]) == ("fijo", "modelo-x")
    assert ledger.verify_chain(ledger.entries(conn, CASE_ID)) == []
