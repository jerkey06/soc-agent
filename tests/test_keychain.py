import os
import stat
import sys

import keyring.errors
import pytest
from typer.testing import CliRunner

from vigil_investigate.app import keychain
from vigil_investigate.app.config import SECRETS
from vigil_investigate.cli.main import app

KEY = "OPENROUTER_API_KEY"


@pytest.fixture
def env(tmp_path):
    """Entorno sin secretos, con config.toml (y secrets.toml) en tmp_path."""
    return {"VIGIL_CONFIG_FILE": str(tmp_path / "config.toml")}


@pytest.fixture
def no_keyring(memory_keyring, monkeypatch):
    def fail(*_):
        raise keyring.errors.NoKeyringError("sin llavero")

    for method in ("get_password", "set_password", "delete_password"):
        monkeypatch.setattr(memory_keyring, method, fail)


def test_keyring_fills_missing_secrets_and_environment_wins(env, memory_keyring):
    keychain.store(KEY, "sk-del-llavero", env)
    keychain.store("OTX_API_KEY", "otx-del-llavero", env)
    env["OTX_API_KEY"] = "otx-del-entorno"

    assert keychain.load(env) == {KEY: keychain.KEYRING}
    assert env[KEY] == "sk-del-llavero"
    assert env["OTX_API_KEY"] == "otx-del-entorno"
    assert keychain.sources(env)["OTX_API_KEY"] == "entorno"
    assert keychain.sources(env)["VIRUSTOTAL_API_KEY"] == "sin definir"


def test_without_keyring_the_private_file_is_used(env, no_keyring, tmp_path):
    value = 'sk-"raro"\\con\nsaltos'
    assert keychain.store(KEY, value, env) == f"archivo {tmp_path / 'secrets.toml'}"
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(tmp_path / "secrets.toml").st_mode) == 0o600

    assert keychain.load(env) == {KEY: keychain.FILE}
    assert env[KEY] == value


def test_remove_deletes_from_keyring_and_file(env, memory_keyring, tmp_path):
    keychain.store(KEY, "sk-1", env)
    (tmp_path / "secrets.toml").write_text(f'{KEY} = "sk-2"\n', encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(tmp_path / "secrets.toml", 0o600)

    assert keychain.remove(KEY, env) == [keychain.KEYRING, keychain.FILE]
    assert keychain.load(env) == {}
    assert keychain.remove(KEY, env) == []


@pytest.mark.skipif(sys.platform == "win32", reason="permisos POSIX")
def test_file_readable_by_others_is_refused(env, tmp_path):
    path = tmp_path / "secrets.toml"
    path.write_text(f'{KEY} = "sk"\n', encoding="utf-8")
    os.chmod(path, 0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        keychain.load(env)


@pytest.mark.parametrize(
    ("text", "message"),
    [('VIGIL_FOO = "x"\n', "no es un secreto conocido"), (f"{KEY} = 1\n", "debe ser texto")],
)
def test_invalid_file_is_rejected(env, tmp_path, text, message):
    path = tmp_path / "secrets.toml"
    path.write_text(text, encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(path, 0o600)
    with pytest.raises(ValueError, match=message):
        keychain.load(env)


def test_unknown_or_empty_secret_is_rejected(env):
    with pytest.raises(ValueError, match="no es un secreto conocido"):
        keychain.store("VIGIL_ANALYST", "ana", env)
    with pytest.raises(ValueError, match="vacío"):
        keychain.store(KEY, "", env)


def test_broken_keyring_does_not_stop_startup(env, memory_keyring, monkeypatch):
    def broken(*_):
        raise RuntimeError("D-Bus caído")

    monkeypatch.setattr(memory_keyring, "get_password", broken)
    assert keychain.load(env) == {}


def test_nothing_is_read_when_the_environment_has_every_secret(env, memory_keyring, monkeypatch):
    env.update({name: "x" for name in SECRETS})
    monkeypatch.setattr(memory_keyring, "get_password", pytest.fail)
    assert keychain.load(env) == {}


def test_cli_stores_lists_and_deletes_without_showing_the_value(memory_keyring, monkeypatch):
    monkeypatch.setenv(KEY, "")  # vacía cuenta como sin definir; monkeypatch la restaura
    runner = CliRunner()

    res = runner.invoke(app, ["secret", "set", KEY], input="sk-secreto-123\n")
    assert res.exit_code == 0, res.output
    assert memory_keyring.get_password(keychain.SERVICE, KEY) == "sk-secreto-123"

    res = runner.invoke(app, ["secret", "list"])
    assert res.exit_code == 0
    assert f"{KEY:24} llavero" in res.output
    assert "sk-secreto-123" not in res.output

    res = runner.invoke(app, ["secret", "delete", KEY])
    assert "borrado del llavero" in res.output


def test_cli_rejects_unknown_secret_before_asking():
    res = CliRunner().invoke(app, ["secret", "set", "VIGIL_ANALYST"])
    assert res.exit_code == 2
    assert "no es un secreto conocido" in " ".join(res.output.split())


def test_legacy_keyring_is_read_and_new_storage_wins(env, memory_keyring):
    memory_keyring.set_password("soc-agent", "SOC_API_TOKEN", "anterior")
    assert keychain.load(env) == {"VIGIL_API_TOKEN": "llavero (anterior)"}
    assert env.pop("VIGIL_API_TOKEN") == "anterior"

    assert keychain.store("SOC_API_TOKEN", "nuevo", env) == keychain.KEYRING
    assert keychain.load(env) == {"VIGIL_API_TOKEN": keychain.KEYRING}
    assert env.pop("VIGIL_API_TOKEN") == "nuevo"
    assert keychain.remove("VIGIL_API_TOKEN", env) == [keychain.KEYRING]
    assert keychain.load(env) == {}


def test_legacy_secret_file_is_read_without_rewriting_it(tmp_path, no_keyring, monkeypatch):
    monkeypatch.setattr(keychain.sys, "platform", "linux")
    old = tmp_path / "soc-agent" / "secrets.toml"
    old.parent.mkdir()
    old.write_text('SOC_API_TOKEN = "anterior"\n', encoding="utf-8")
    if os.name != "nt":
        old.chmod(0o600)
    else:
        # La comprobación POSIX se prueba por separado.
        monkeypatch.setattr(keychain.sys, "platform", "win32")
    env = {"XDG_CONFIG_HOME": str(tmp_path), "APPDATA": str(tmp_path)}
    before = old.read_bytes()
    assert keychain.load(env) == {"VIGIL_API_TOKEN": "archivo (anterior)"}
    assert env["VIGIL_API_TOKEN"] == "anterior"
    assert old.read_bytes() == before
    assert not keychain.secrets_path(env).exists()


def test_deleting_one_legacy_secret_preserves_the_other_names(tmp_path, no_keyring):
    env = {"SOC_CONFIG_FILE": str(tmp_path / "config.toml")}
    old = tmp_path / "secrets.toml"
    old.write_text(
        'SOC_API_TOKEN = "anterior"\nSOC_DATABASE_URL = "postgresql://localhost/vigil"\n',
        encoding="utf-8",
    )
    if os.name != "nt":
        old.chmod(0o600)
    assert keychain.remove("VIGIL_API_TOKEN", env) == [keychain.FILE]
    assert old.read_text(encoding="utf-8") == 'SOC_DATABASE_URL = "postgresql://localhost/vigil"\n'
