from pathlib import Path

import pytest
from typer.testing import CliRunner

from vigil_investigate.app import config
from vigil_investigate.cli.main import app
from vigil_investigate.settings import get_env

TOML = """
[general]
analyst = "ana"
artifact_dir = "~/vigil/artefactos"
internal_domains = ["acme.local", "corp.acme.com"]

[llm]
provider = "local"
model = "llama3.1"

[limits]
max_tokens = 50000
"""


def _write(tmp_path: Path, text: str) -> dict[str, str]:
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return {"VIGIL_CONFIG_FILE": str(path)}


def test_file_fills_missing_variables(tmp_path):
    env = _write(tmp_path, TOML)
    assert config.load(env) == tmp_path / "config.toml"
    assert env["VIGIL_ANALYST"] == "ana"
    assert Path(env["VIGIL_ARTIFACT_DIR"]) == Path.home() / "vigil" / "artefactos"
    assert env["VIGIL_INTERNAL_DOMAINS"] == "acme.local,corp.acme.com"
    assert env["VIGIL_LLM_PROVIDER"] == "local"
    assert env["VIGIL_MAX_TOKENS"] == "50000"


def test_environment_wins_and_empty_counts_as_unset(tmp_path):
    env = _write(tmp_path, TOML) | {"VIGIL_LLM_MODEL": "otro", "VIGIL_ANALYST": ""}
    config.load(env)
    assert env["VIGIL_LLM_MODEL"] == "otro"
    assert env["VIGIL_ANALYST"] == "ana"


def test_missing_file_changes_nothing(tmp_path):
    env = {"VIGIL_CONFIG_FILE": str(tmp_path / "no-existe.toml")}
    assert config.load(env) is None
    assert env == {"VIGIL_CONFIG_FILE": str(tmp_path / "no-existe.toml")}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[llm]\napi_key = "sk-123"', "Los secretos van en vigil secret set"),
        ('[general]\nanalist = "ana"', "clave desconocida general.analist"),
        ("[limits]\nmax_tokens = true", "limits.max_tokens debe ser un entero"),
        ('[limits]\nmax_tokens = "10"', "limits.max_tokens debe ser un entero"),
        ("[intel]\nproviders = [1]", "intel.providers debe ser una lista de textos"),
        ('analyst = "ana"', "'analyst' debe ser una sección"),
        ("[llm\n", "TOML no válido"),
    ],
)
def test_invalid_files_are_rejected(tmp_path, text, message):
    with pytest.raises(ValueError, match=message):
        config.load(_write(tmp_path, text))


def test_default_path_per_platform(monkeypatch):
    monkeypatch.setattr(config.sys, "platform", "linux")
    assert config.config_path({"XDG_CONFIG_HOME": "/x"}) == Path("/x/vigil/config.toml")
    monkeypatch.setattr(config.sys, "platform", "win32")
    assert config.config_path({"APPDATA": "C:/AD"}) == Path("C:/AD/vigil/config.toml")


def test_every_key_maps_to_a_known_non_secret_variable():
    assert not set(config.KEYS.values()) & set(config.SECRETS)


def test_cli_reports_a_broken_config(tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIL_CONFIG_FILE", _write(tmp_path, "[llm\n")["VIGIL_CONFIG_FILE"])
    res = CliRunner().invoke(app, ["playbooks", "list"])
    assert res.exit_code == 2
    assert "TOML no válido" in " ".join(res.output.split())  # Rich parte la línea a 80 columnas


def test_legacy_environment_and_toml_have_an_upgrade_path(tmp_path, monkeypatch):
    monkeypatch.setattr(config.sys, "platform", "linux")
    previous = tmp_path / "soc-agent" / "config.toml"
    previous.parent.mkdir()
    previous.write_text(TOML, encoding="utf-8")
    env = {"XDG_CONFIG_HOME": str(tmp_path), "SOC_ANALYST": "anterior"}
    assert config.load(env) == previous
    assert get_env("VIGIL_ANALYST", environ=env) == "anterior"
    assert env["VIGIL_LLM_MODEL"] == "llama3.1"

    current = config.config_path(env)
    current.parent.mkdir()
    current.write_text('[llm]\nmodel = "nuevo"\n', encoding="utf-8")
    upgraded = {
        "XDG_CONFIG_HOME": str(tmp_path),
        "SOC_ANALYST": "anterior",
        "VIGIL_ANALYST": "nuevo",
    }
    assert config.load(upgraded) == current
    assert get_env("VIGIL_ANALYST", environ=upgraded) == "nuevo"
    assert upgraded["VIGIL_LLM_MODEL"] == "nuevo"


def test_legacy_database_environment_is_honored_without_cli(monkeypatch):
    from vigil_investigate.app.workspace import required_env

    monkeypatch.delenv("VIGIL_DATABASE_URL", raising=False)
    monkeypatch.setenv("SOC_DATABASE_URL", "postgresql://localhost/vigil")
    assert required_env("VIGIL_DATABASE_URL") == "postgresql://localhost/vigil"
