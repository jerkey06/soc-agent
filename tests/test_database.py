import subprocess
import tomllib

import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from vigil_investigate.app import config, database
from vigil_investigate.cli.main import app


class FakeDocker:
    """Docker simulado: qué contenedor y volumen existen y qué órdenes llegan."""

    def __init__(self, ring, state: str | None = None, volume: bool = False) -> None:
        self.ring = ring
        self.state = state
        self.volume = volume
        self.calls: list[tuple[tuple[str, ...], str | None]] = []
        self.stored_at_run: dict[str, str] = {}

    def __call__(self, *args: str, password: str | None = None, timeout: float = 0) -> str:
        self.calls.append((args, password))
        if args[:2] == ("container", "inspect"):
            if self.state is None:
                raise RuntimeError("no existe")
            return self.state
        if args[:2] == ("volume", "inspect") and not self.volume:
            raise RuntimeError("no existe")
        if args[0] == "run":
            self.stored_at_run = {user: value for (_, user), value in self.ring.store.items()}
        return ""

    def ran(self, verb: str) -> list[tuple[str, ...]]:
        return [args for args, _ in self.calls if args[0] == verb]


@pytest.fixture
def docker(cfg, monkeypatch, memory_keyring):
    fake = FakeDocker(memory_keyring)
    monkeypatch.setattr(database, "_docker", fake)
    for step in ("wait_ready", "migrate", "ensure_app_user"):
        monkeypatch.setattr(database, step, lambda *a, **k: None)
    return fake


def test_new_container_stores_passwords_first_and_never_puts_them_in_argv(docker, monkeypatch):
    monkeypatch.setattr(database, "_free_port", lambda: 5433)
    db = database.setup()
    assert db == database.ManagedDb(port=5433, created=True)
    (run,) = docker.ran("run")
    password = next(p for args, p in docker.calls if args[0] == "run")
    assert password
    assert all(password not in arg for arg in run)
    assert "127.0.0.1:5433:5432" in run  # solo localhost
    owner = sa.engine.make_url(docker.stored_at_run["VIGIL_DATABASE_OWNER_URL"])  # antes del run
    assert "VIGIL_DATABASE_URL" in docker.stored_at_run
    assert (owner.username, owner.password, owner.port) == ("vigil_owner", password, 5433)


def test_existing_stopped_container_is_started_and_reused(docker, monkeypatch):
    docker.state = "exited"
    owner = database.url("vigil_owner", "clave-dueno", 5440)
    monkeypatch.setenv("VIGIL_DATABASE_OWNER_URL", owner)
    monkeypatch.setenv("VIGIL_DATABASE_URL", database.url("vigil_app_user", "clave-app", 5440))
    assert database.setup() == database.ManagedDb(port=5440, created=False)
    assert docker.ran("start") == [("start", database.CONTAINER)]
    assert not docker.ran("run")


def test_container_without_credentials_is_refused(docker):
    docker.state = "running"
    with pytest.raises(RuntimeError, match="falta VIGIL_DATABASE_OWNER_URL"):
        database.setup()


def test_leftover_volume_without_credentials_is_refused(docker):
    docker.volume = True
    with pytest.raises(RuntimeError, match=f"docker volume rm {database.VOLUME}"):
        database.setup()
    assert not docker.ran("run")


def test_missing_docker_is_a_clear_error(monkeypatch):
    def missing(*a, **k):
        raise FileNotFoundError("docker")

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(RuntimeError, match="Docker no está instalado"):
        database.setup()


def test_init_managed_db_saves_config_then_prepares_the_database(cfg, docker):
    res = CliRunner().invoke(app, ["init", "-y", "--no-check", "--managed-db"])
    assert res.exit_code == 0, res.output
    assert "Base de datos creada en 127.0.0.1" in " ".join(res.output.split())
    data = tomllib.loads(cfg.read_text(encoding="utf-8"))
    assert data["general"]["artifact_dir"] == str(config.data_dir() / "artefactos")


def test_init_managed_db_failure_exits_with_the_retry_hint(cfg, docker):
    docker.volume = True
    res = CliRunner().invoke(app, ["init", "-y", "--no-check", "--managed-db"])
    assert res.exit_code == 2
    assert "vigil init --yes --managed-db" in " ".join(res.output.split())
    assert cfg.exists()  # la configuración ya quedó guardada


def test_app_user_is_created_in_vigil_app_and_its_password_rotated(engine):
    owner_url = engine.url.render_as_string(hide_password=False)
    user = "vigil_app_prueba"
    try:
        first, rotated = "primera-prueba_1", "segunda-prueba_2"  # solo en la base de pruebas
        database.ensure_app_user(owner_url, first, user)
        database.ensure_app_user(owner_url, rotated, user)  # ya existe: ALTER
        app_url = engine.url.set(username=user, password=rotated)
        app_engine = sa.create_engine(app_url)
        with app_engine.connect() as conn:
            member = "SELECT pg_has_role(current_user, 'vigil_app', 'member')"
            assert conn.execute(sa.text(member)).scalar() is True
        app_engine.dispose()
        with pytest.raises(ValueError):
            database.ensure_app_user(owner_url, "x' OR '1", user)
    finally:
        with engine.begin() as conn:
            conn.execute(sa.text(f'DROP ROLE IF EXISTS "{user}"'))
