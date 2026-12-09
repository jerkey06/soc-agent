from pathlib import Path

import pytest
from typer.testing import CliRunner

from soc_agent.app import config
from soc_agent.cli.main import app

TOML = """
[general]
analyst = "ana"
artifact_dir = "~/soc/artefactos"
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
    return {"SOC_CONFIG_FILE": str(path)}


def test_file_fills_missing_variables(tmp_path):
    env = _write(tmp_path, TOML)
    assert config.load(env) == tmp_path / "config.toml"
    assert env["SOC_ANALYST"] == "ana"
    assert Path(env["SOC_ARTIFACT_DIR"]) == Path.home() / "soc" / "artefactos"
    assert env["SOC_INTERNAL_DOMAINS"] == "acme.local,corp.acme.com"
    assert env["SOC_LLM_PROVIDER"] == "local"
    assert env["SOC_MAX_TOKENS"] == "50000"


def test_environment_wins_and_empty_counts_as_unset(tmp_path):
    env = _write(tmp_path, TOML) | {"SOC_LLM_MODEL": "otro", "SOC_ANALYST": ""}
    config.load(env)
    assert env["SOC_LLM_MODEL"] == "otro"
    assert env["SOC_ANALYST"] == "ana"


def test_missing_file_changes_nothing(tmp_path):
    env = {"SOC_CONFIG_FILE": str(tmp_path / "no-existe.toml")}
    assert config.load(env) is None
    assert env == {"SOC_CONFIG_FILE": str(tmp_path / "no-existe.toml")}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[llm]\napi_key = "sk-123"', "Los secretos van en variables de entorno"),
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
    assert config.config_path({"XDG_CONFIG_HOME": "/x"}) == Path("/x/soc-agent/config.toml")
    monkeypatch.setattr(config.sys, "platform", "win32")
    assert config.config_path({"APPDATA": "C:/AD"}) == Path("C:/AD/soc-agent/config.toml")


def test_every_key_maps_to_a_known_non_secret_variable():
    assert not set(config.KEYS.values()) & set(config.SECRETS)


def test_cli_reports_a_broken_config(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_CONFIG_FILE", _write(tmp_path, "[llm\n")["SOC_CONFIG_FILE"])
    res = CliRunner().invoke(app, ["playbooks", "list"])
    assert res.exit_code == 2
    assert "TOML no válido" in " ".join(res.output.split())  # Rich parte la línea a 80 columnas
