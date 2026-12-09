"""Adaptador de modelo local y seudonimización (H3-13), con datos sintéticos."""

import json

import pytest
from pydantic import BaseModel

from vigil_investigate.core import states
from vigil_investigate.core.model_calls import call_model
from vigil_investigate.core.policy import violation
from vigil_investigate.core.pseudonyms import Pseudonymizer
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger
from vigil_investigate.llm import LLMError, provider_from_env
from vigil_investigate.llm.base import LLMResponse, Message, ToolCall
from vigil_investigate.llm.local import LocalProvider

PUBLIC = "9.9.9.9"


class _Post:
    def __init__(self, content='{"answer": "hola"}'):
        self.calls = []
        self.content = content

    def __call__(self, url, headers, body, timeout):
        self.calls.append((url, headers, json.loads(body)))
        message = {"role": "assistant", "content": self.content}
        return 200, json.dumps({"model": "llama3.1:8b", "choices": [{"message": message}]}).encode()


class _Answer(BaseModel):
    answer: str


# --- Adaptador local ---


def test_local_provider_speaks_chat_completions_without_routing():
    post = _Post()
    provider = LocalProvider("llama3.1:8b", post=post)
    response = provider.complete([Message(role="user", content="hola")], response_schema=_Answer)
    url, headers, body = post.calls[0]
    assert url == "http://127.0.0.1:11434/v1/chat/completions"
    assert "Authorization" not in headers and "provider" not in body
    assert body["response_format"]["json_schema"]["name"] == "_Answer"
    assert response.provider == "local" and response.structured == {"answer": "hola"}
    assert response.upstream_provider is None and response.usage.cost_micro is None
    assert repr(provider) == "LocalProvider(model='llama3.1:8b')"


@pytest.mark.parametrize(
    ("url", "remote"),
    [
        ("http://127.0.0.1:8080/v1/chat/completions", False),
        ("http://localhost:11434/v1/chat/completions", False),
        ("http://[::1]:8000/v1/chat/completions", False),
        ("http://ollama:11434/v1/chat/completions", True),  # otro contenedor: no se verifica
        ("https://llm.example/v1/chat/completions", True),
    ],
)
def test_local_provider_is_local_only_on_loopback(url, remote):
    provider = LocalProvider("m", url=url)
    assert provider.remote is remote
    assert (violation(DataPolicy.LOCAL, provider) is None) is (not remote)


def test_local_provider_from_env(monkeypatch):
    monkeypatch.setenv("VIGIL_LLM_PROVIDER", "local")
    monkeypatch.setenv("VIGIL_LLM_MODEL", "llama3.1:8b")
    monkeypatch.delenv("VIGIL_LOCAL_LLM_URL", raising=False)
    assert provider_from_env().remote is False
    monkeypatch.setenv("VIGIL_LOCAL_LLM_URL", "file:///tmp/x")
    with pytest.raises(LLMError, match="http"):
        provider_from_env()


def test_pseudonymized_policy_allows_remote_providers():
    remote = LocalProvider("m", url="https://llm.example/v1/chat/completions")
    assert violation(DataPolicy.REMOTE_PSEUDONYMIZED, remote) is None


# --- Seudonimización ---


def _masker():
    known = {
        "CORP\\ana": "user",
        "ana": "user",
        "ws01.corp.example": "host",
        "ws01": "host",
        "-": "user",
    }
    return Pseudonymizer(known, suffixes=("corp", "local"))


def test_replaces_known_entities_emails_internal_ips_and_domains():
    m = _masker()
    text = (
        "CORP\\ana inició sesión en WS01 y en ws01.corp.example desde 10.0.0.5 hacia "
        f"{PUBLIC}; avisó a ana@example.org; consultó intranet.corp - hash e3b0c442"
    )
    out = m.text(text)
    assert out == (
        "USER-1 inició sesión en HOST-1 y en HOST-2 desde IP-1 hacia "
        f"{PUBLIC}; avisó a EMAIL-1; consultó DOMAIN-1 - hash e3b0c442"
    )
    # El mismo texto da los mismos seudónimos; la forma escapada en JSON también.
    assert m.text(json.dumps({"user": "CORP\\ana"})) == '{"user": "USER-1"}'
    assert m.restore_text(out) == text.replace("WS01", "ws01")  # vuelve el valor canónico
    # Un JSON en el contenido se restaura sin romper los escapes.
    response = LLMResponse(provider="p", model="m", content='{"user": "USER-1"}')
    assert json.loads(m.restore(response).content) == {"user": "CORP\\ana"}
    assert m.restore_text("USER-9 no existe") == "USER-9 no existe"


def test_numbering_is_stable_across_calls():
    history = [Message(role="user", content="ana en ws01"), Message(role="assistant", content="ok")]
    first = _masker().messages(history)
    second = _masker().messages([*history, Message(role="user", content="y 10.0.0.9")])
    assert second[: len(first)] == first
    assert second[-1].content == "y IP-1"


def test_tool_calls_and_structured_output_are_masked_and_restored():
    m = _masker()
    call = ToolCall(id="1", name="logs.query", arguments={"host": "ws01"})
    sent = m.messages([Message(role="assistant", tool_calls=[call])])
    assert sent[0].tool_calls[0].arguments == {"host": "HOST-1"}
    response = LLMResponse(
        provider="p", model="m", content="Revisa HOST-1",
        tool_calls=[ToolCall(id="2", name="logs.query", arguments={"filters": ["HOST-1"]})],
        structured={"claim": "HOST-1 falló", "entities": ["HOST-1"]},
    )  # fmt: skip
    restored = m.restore(response)
    assert restored.content == "Revisa ws01"
    assert restored.tool_calls[0].arguments == {"filters": ["ws01"]}
    assert restored.structured == {"claim": "ws01 falló", "entities": ["ws01"]}


# --- Con PostgreSQL ---


class _Capture:
    name, model, remote = "remoto", "m", True

    def __init__(self):
        self.sent = []

    def complete(self, messages, tools=(), response_schema=None):
        self.sent = list(messages)
        return LLMResponse(provider=self.name, model=self.model, content="Bloquea HOST-1")


def _case(conn, policy):
    case = states.create(conn, data_policy=policy)
    states.transition(conn, case.id, S.PLANIFICADA)
    states.transition(conn, case.id, S.RECOLECTANDO)
    return case.id


@pytest.mark.parametrize("policy", [DataPolicy.REMOTE_PSEUDONYMIZED, DataPolicy.REMOTE])
def test_call_model_masks_known_case_entities(conn, tmp_path, policy):
    from vigil_investigate.app.cases import add_artifact
    from vigil_investigate.core.ingest import ingest
    from vigil_investigate.evidence.store import ArtifactStore

    case_id = _case(conn, policy)
    store = ArtifactStore(tmp_path / "store")
    log = tmp_path / "auth.log"
    log.write_text(
        "2026-12-08T12:00:01Z srvdb01 sshd[41]: Failed password for marta from 10.0.0.5 "
        "port 22 ssh2\n",
        "utf-8",
    )
    art = add_artifact(conn, store, case_id, log)
    ingest(conn, store, case_id, art.id, "linux_auth")

    provider = _Capture()
    text = f"marta falló en srvdb01 desde 10.0.0.5 y {PUBLIC}"
    response = call_model(conn, provider, case_id, "t-v1", [Message(role="user", content=text)])
    record = ledger.entries(conn, case_id)[-1].content
    if policy is DataPolicy.REMOTE_PSEUDONYMIZED:
        assert provider.sent[0].content == f"USER-1 falló en HOST-1 desde IP-1 y {PUBLIC}"
        assert response.content == "Bloquea srvdb01"
        assert record["pseudonyms"] == 3
    else:
        assert provider.sent[0].content == text
        assert response.content == "Bloquea HOST-1" and "pseudonyms" not in record
