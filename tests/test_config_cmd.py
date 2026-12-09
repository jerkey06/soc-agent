import os
import sys
import tomllib

from typer.testing import CliRunner

from vigil_investigate.cli.main import Session, app


def _out(res) -> str:
    return " ".join(res.output.split())  # Rich parte las líneas a 80 columnas


def test_set_get_and_list_show_value_and_origin(cfg, monkeypatch):
    runner = CliRunner()
    res = runner.invoke(app, ["config", "set", "general.internal_domains", "corp.example, lab"])
    assert res.exit_code == 0, res.output
    assert runner.invoke(app, ["config", "set", "limits.max_tokens", "5000"]).exit_code == 0
    data = tomllib.loads(cfg.read_text(encoding="utf-8"))
    assert data == {
        "general": {"internal_domains": ["corp.example", "lab"]},
        "limits": {"max_tokens": 5000},
    }
    assert runner.invoke(app, ["config", "get", "limits.max_tokens"]).output == "5000\n"

    monkeypatch.setenv("VIGIL_LLM_MODEL", "del-entorno")
    listing = runner.invoke(app, ["config", "list"]).output
    lines = {line.split()[0]: line for line in listing.splitlines()[1:]}
    assert lines["limits.max_tokens"].split()[1:] == ["archivo", "5000"]
    assert lines["llm.model"].split()[1:] == ["entorno", "(VIGIL_LLM_MODEL)", "del-entorno"]
    assert lines["ui.theme"].split()[1:] == ["sin", "definir"]


def test_set_warns_when_the_environment_still_wins(cfg, monkeypatch):
    monkeypatch.setenv("VIGIL_LLM_MODEL", "del-entorno")
    res = CliRunner().invoke(app, ["config", "set", "llm.model", "otro"])
    assert res.exit_code == 0
    assert "VIGIL_LLM_MODEL sigue mandando" in _out(res)
    assert os.environ["VIGIL_LLM_MODEL"] == "del-entorno"


def test_set_rejects_secrets_unknown_keys_and_bad_values(cfg):
    runner = CliRunner()
    res = runner.invoke(app, ["config", "set", "llm.api_key", "sk-1"])
    assert res.exit_code == 2
    assert "vigil secret set" in _out(res)
    assert runner.invoke(app, ["config", "get", "llm.modelo"]).exit_code == 2
    res = runner.invoke(app, ["config", "set", "limits.max_tokens", "mucho"])
    assert "debe ser un entero" in _out(res)
    assert runner.invoke(app, ["config", "set", "ui.theme", "rosa"]).exit_code == 2
    assert not cfg.exists()


def test_session_config_changes_the_running_value(cfg):
    session = Session(ws=None)
    session.handle("/config llm.model 'openai/gpt-4o'")
    assert os.environ["VIGIL_LLM_MODEL"] == "openai/gpt-4o"  # sin reiniciar la sesión
    assert tomllib.loads(cfg.read_text(encoding="utf-8")) == {"llm": {"model": "openai/gpt-4o"}}


def _editor(tmp_path, monkeypatch, text: str) -> None:
    script = tmp_path / "editor.py"
    script.write_text(
        f"import sys\nopen(sys.argv[1], 'a', encoding='utf-8').write({text!r})\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("VISUAL", f'"{sys.executable}" "{script}"')


def test_edit_creates_the_file_and_validates_it(cfg, tmp_path, monkeypatch):
    _editor(tmp_path, monkeypatch, '[llm]\nmodel = "x/y"\n')
    res = CliRunner().invoke(app, ["config", "edit"])
    assert res.exit_code == 0, res.output
    assert "es válido" in _out(res)
    assert tomllib.loads(cfg.read_text(encoding="utf-8")) == {"llm": {"model": "x/y"}}


def test_edit_reports_an_invalid_result(cfg, tmp_path, monkeypatch):
    _editor(tmp_path, monkeypatch, "[llm]\nmodelo = 1\n")
    res = CliRunner().invoke(app, ["config", "edit"])
    assert res.exit_code == 2
    assert "clave desconocida llm.modelo" in _out(res)
