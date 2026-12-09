import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from vigil_investigate.app import cases, workspace
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.core import states
from vigil_investigate.core.model_calls import call_model
from vigil_investigate.core.policy import PolicyViolation, set_policy, violation
from vigil_investigate.domain.models import DataPolicy
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.llm.base import LLMError, LLMResponse, Message
from vigil_investigate.llm.openrouter import OpenRouterProvider
from vigil_investigate.llm.recorded import ReplayProvider
from vigil_investigate.storage.tables import human_action, investigation


class _Provider:
    def __init__(self, remote):
        self.name, self.model, self.remote, self.calls = "fijo", "modelo-x", remote, 0

    def complete(self, messages, tools=(), response_schema=None):
        self.calls += 1
        return LLMResponse(provider=self.name, model=self.model, content="ok")


class _Undeclared:
    name, model = "sin-declarar", "m"


# --- Sin base de datos ---


@pytest.mark.parametrize(
    ("policy", "remote", "allowed"),
    [
        (DataPolicy.LOCAL, True, False),
        (DataPolicy.LOCAL, False, True),
        (DataPolicy.REMOTE, True, True),
        (DataPolicy.REMOTE, False, True),
    ],
)
def test_policy_matrix(policy, remote, allowed):
    assert (violation(policy, _Provider(remote)) is None) is allowed


def test_undeclared_provider_counts_as_remote():
    assert "proveedor remoto" in violation(DataPolicy.LOCAL, _Undeclared())


def test_providers_declare_where_data_goes(tmp_path):
    (tmp_path / "g.jsonl").write_text("")
    assert OpenRouterProvider("x", "m").remote is True
    assert ReplayProvider(tmp_path / "g.jsonl").remote is False


def test_default_policy_from_env(monkeypatch):
    monkeypatch.delenv("VIGIL_DATA_POLICY", raising=False)
    assert cases.default_policy() is DataPolicy.LOCAL
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote")
    assert cases.default_policy() is DataPolicy.REMOTE
    monkeypatch.setenv("VIGIL_DATA_POLICY", "remoto")
    with pytest.raises(ValueError, match="local, remote_pseudonymized o remote"):
        cases.default_policy()


def test_session_policy_needs_open_case(monkeypatch, tmp_path):
    ws = type("W", (), {"store": ArtifactStore(tmp_path), "close": lambda self: None})()
    monkeypatch.setattr(workspace.Workspace, "from_env", classmethod(lambda cls: ws))
    monkeypatch.setattr(cli_main.console, "width", 200)
    monkeypatch.setattr(cli_main, "_first_run", lambda: False)
    res = CliRunner().invoke(app, [], input="/politica remoto\n/ayuda\n")
    assert "No hay un caso abierto" in res.output
    assert "/politica [local|seudonimizado|remoto]" in res.output


# --- Con PostgreSQL ---


def test_new_case_is_local_and_records_it(conn, monkeypatch):
    monkeypatch.delenv("VIGIL_DATA_POLICY", raising=False)
    case = cases.open_case(conn, "ana")
    assert case.data_policy is DataPolicy.LOCAL
    assert states.get(conn, case.id).data_policy is DataPolicy.LOCAL
    assert ledger.entries(conn, case.id)[0].content == {"analyst": "ana", "data_policy": "local"}

    monkeypatch.setenv("VIGIL_DATA_POLICY", "remote")
    assert cases.open_case(conn, "ana").data_policy is DataPolicy.REMOTE


def test_existing_rows_default_to_local(conn):
    # La fila del fixture se insertó sin data_policy: la base aplica el valor por defecto.
    assert states.get(conn, "INC-TEST-1").data_policy is DataPolicy.LOCAL


def test_only_an_analyst_changes_the_policy(conn):
    case = states.create(conn)
    with pytest.raises(ValueError, match="requiere un analista"):
        set_policy(conn, case.id, DataPolicy.REMOTE, analyst="")

    updated = set_policy(conn, case.id, DataPolicy.REMOTE, analyst="ana", reason="datos sintéticos")
    assert updated.data_policy is DataPolicy.REMOTE
    assert states.get(conn, case.id).data_policy is DataPolicy.REMOTE
    actions = conn.execute(
        sa.select(human_action.c.user, human_action.c.action).where(
            human_action.c.investigation_id == case.id
        )
    ).all()
    assert [tuple(a) for a in actions] == [("ana", "data_policy:remote")]
    last = ledger.entries(conn, case.id)[-1]
    assert last.entry_type == "data_policy_changed"
    assert last.content == {
        "from": "local",
        "to": "remote",
        "by": "ana",
        "reason": "datos sintéticos",
    }

    # Repetir la misma política no deja entradas nuevas.
    set_policy(conn, case.id, DataPolicy.REMOTE, analyst="ana")
    assert len(ledger.entries(conn, case.id)) == 2


def test_closed_case_policy_cannot_change(conn):
    case = states.create(conn)
    conn.execute(
        sa.update(investigation).where(investigation.c.id == case.id).values(state="CERRADA")
    )
    with pytest.raises(ValueError, match="ya no admite cambios"):
        cases.set_data_policy(conn, case.id, DataPolicy.REMOTE, "ana")


def _collecting_case(conn, policy):
    case = states.create(conn, data_policy=policy)
    states.transition(conn, case.id, S.PLANIFICADA)
    states.transition(conn, case.id, S.RECOLECTANDO)
    return case.id


def test_local_case_blocks_remote_provider(conn):
    case_id = _collecting_case(conn, DataPolicy.LOCAL)
    remote = _Provider(remote=True)
    with pytest.raises(PolicyViolation, match="solo local") as e:
        call_model(conn, remote, case_id, "v1", [Message(role="user", content="hola")])
    assert isinstance(e.value, LLMError)
    assert remote.calls == 0  # nada salió al proveedor

    entries = ledger.entries(conn, case_id)
    blocked = [x.content for x in entries if x.entry_type == "llm_call"]
    assert blocked[0]["status"] == "blocked" and "solo local" in blocked[0]["error"]
    case, reason = states.resume(conn, case_id)
    assert case.state is S.ESPERANDO_ANALISTA and "solo local" in reason


def test_local_case_allows_local_provider_and_remote_case_allows_remote(conn):
    local_case = _collecting_case(conn, DataPolicy.LOCAL)
    call_model(conn, _Provider(remote=False), local_case, "v1", [Message(role="user", content="x")])

    remote_case = _collecting_case(conn, DataPolicy.REMOTE)
    remote = _Provider(remote=True)
    call_model(conn, remote, remote_case, "v1", [Message(role="user", content="x")])
    assert remote.calls == 1
    assert states.get(conn, remote_case).state is S.RECOLECTANDO
