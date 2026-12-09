import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from vigil_investigate.app import doctor
from vigil_investigate.cli.main import app
from vigil_investigate.tools import intel as intel_tools
from vigil_investigate.tools.intel import ProviderError


@pytest.fixture(autouse=True)
def _no_docker(monkeypatch):
    """Ni lento ni dependiente de si quien ejecuta tiene Docker."""
    monkeypatch.setattr(doctor.shutil, "which", lambda _: None)


def _by_name(checks) -> dict:
    return {c.name: c for c in checks}


def _out(res) -> str:
    return " ".join(res.output.split())  # Rich parte las líneas a 80 columnas


def test_offline_run_reports_every_gap_with_its_fix(cfg, net):
    checks = _by_name(doctor.run(online=False))
    assert not net  # sin red
    assert checks["Python"].status == "ok"
    assert checks["Configuración"].status == "aviso"
    assert checks["Configuración"].fix == "Ejecuta vigil init"
    assert checks["Docker"].status == "aviso"
    assert checks["Base de datos"].status == "fallo"
    assert "vigil init --yes --managed-db" in checks["Base de datos"].fix
    assert checks["Almacén de originales"].status == "fallo"
    assert checks["Clave de OpenRouter"].fix == "vigil secret set OPENROUTER_API_KEY"
    assert checks["Modelo"].fix == "vigil config set llm.model <modelo>"
    assert checks["Inteligencia"].status == "ok"


def test_online_checks_keys_model_and_intel(cfg, net, monkeypatch, tmp_path):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-buena")
    monkeypatch.setenv("VIGIL_LLM_MODEL", "gpt-4o-x")
    monkeypatch.setenv("VIGIL_INTEL_PROVIDERS", "otx,virustotal")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "mala")
    monkeypatch.setenv("VIGIL_ARTIFACT_DIR", str(tmp_path / "nuevo" / "almacen"))
    checks = _by_name(doctor.run())
    assert checks["Clave de OpenRouter"].status == "ok"
    assert checks["Modelo"].status == "fallo"
    assert "¿Quizá" in checks["Modelo"].detail
    assert checks["Inteligencia: otx"].detail == "sin OTX_API_KEY (opcional)"
    assert checks["Inteligencia: virustotal"].status == "fallo"
    assert "vigil secret set VIRUSTOTAL_API_KEY" in checks["Inteligencia: virustotal"].fix
    assert checks["Almacén de originales"].status == "ok"  # se creará dentro de tmp_path


def test_unreachable_service_is_a_warning_but_a_dead_local_server_fails(cfg, monkeypatch):
    def offline(url, headers, timeout):
        raise ProviderError("sin red", retryable=True)

    monkeypatch.setattr(intel_tools, "http_get", offline)
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-buena")
    monkeypatch.setenv("VIGIL_LLM_MODEL", "openai/gpt-4o-mini")
    checks = _by_name(doctor.run())
    assert checks["Clave de OpenRouter"].status == "aviso"
    assert checks["Modelo"].status == "aviso"

    monkeypatch.setenv("VIGIL_LLM_PROVIDER", "local")
    checks = _by_name(doctor.run())
    assert "Clave de OpenRouter" not in checks
    assert checks["Modelo"].status == "fallo"
    assert "ollama serve" in checks["Modelo"].fix


def test_unreachable_database_fails_with_the_compose_fix(cfg, monkeypatch):
    monkeypatch.setenv("VIGIL_DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1:1/vigil")
    check = _by_name(doctor.run(online=False))["Base de datos"]
    assert check.status == "fallo"
    assert check.detail.startswith("no conecta")
    assert "vigil init --yes --managed-db" in check.fix


def test_migrated_database_is_ok_and_a_missing_table_is_reported(engine, cfg, monkeypatch):
    monkeypatch.setenv("VIGIL_DATABASE_URL", engine.url.render_as_string(hide_password=False))
    assert _by_name(doctor.run(online=False))["Base de datos"].status == "ok"

    extra = sa.MetaData()
    sa.Table("tabla_futura", extra, sa.Column("id", sa.Integer))
    monkeypatch.setattr(doctor, "metadata", extra)
    check = _by_name(doctor.run(online=False))["Base de datos"]
    assert check.status == "fallo"
    assert "tabla_futura" in check.detail
    assert "migrate" in check.fix


def test_cli_exit_code_and_broken_config_still_lets_doctor_and_config_run(cfg):
    cfg.write_text("[llm\n", encoding="utf-8")
    res = CliRunner().invoke(app, ["doctor", "--no-check"])
    assert res.exit_code == 1
    assert "TOML no válido" in _out(res)
    assert "vigil config edit" in _out(res)
    assert "fallos" in _out(res)

    res = CliRunner().invoke(app, ["config", "list"])
    assert res.exit_code == 0
    assert "TOML no válido" in _out(res)  # avisa, pero deja arreglarlo
    assert CliRunner().invoke(app, ["playbooks", "list"]).exit_code == 2
