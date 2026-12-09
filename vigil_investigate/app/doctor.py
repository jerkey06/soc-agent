"""`vigil doctor` (H6-07): diagnóstico del entorno, cada fallo con su arreglo.

Cada comprobación captura sus propios errores: un fallo nunca impide ver los demás.
"""

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import sqlalchemy as sa
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

from vigil_investigate import storage
from vigil_investigate.app import config, setup
from vigil_investigate.pcap.queue import QUEUE_ROOT
from vigil_investigate.settings import get_env
from vigil_investigate.storage.tables import metadata

Status = Literal["ok", "aviso", "fallo"]


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str
    fix: str = ""


def _python() -> Check:
    # El paquete exige 3.12 (requires-python): si esto corre, la versión vale.
    return Check("Python", "ok", ".".join(map(str, sys.version_info[:3])))


def _config() -> Check:
    path = config.config_path()
    if not path.is_file():
        return Check("Configuración", "aviso", f"sin {path}", "Ejecuta vigil init")
    try:
        config.read(path)
    except (ValueError, OSError) as e:
        return Check("Configuración", "fallo", str(e), "Corrígelo con vigil config edit")
    return Check("Configuración", "ok", str(path))


def _docker() -> Check:
    if shutil.which("docker") is None:
        return Check(
            "Docker", "aviso", "no está instalado", "Hace falta para la base y el sandbox de TShark"
        )
    try:
        done = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return Check("Docker", "aviso", f"no responde: {e}", "Arranca Docker Desktop o dockerd")
    if done.returncode != 0:
        return Check(
            "Docker", "aviso", "el servicio no responde", "Arranca Docker Desktop o dockerd"
        )
    return Check("Docker", "ok", f"servidor {done.stdout.strip()}")


def _head() -> str | None:
    return ScriptDirectory(str(Path(storage.__file__).parent / "migrations")).get_current_head()


def _schema_gaps(conn: sa.Connection) -> list[str]:
    """Tablas o columnas del código que faltan en la base (pg_catalog, sin privilegios)."""
    inspector = sa.inspect(conn)
    gaps = []
    for table in metadata.sorted_tables:
        if not inspector.has_table(table.name):
            gaps.append(table.name)
            continue
        present = {c["name"] for c in inspector.get_columns(table.name)}
        gaps += [f"{table.name}.{c.name}" for c in table.columns if c.name not in present]
    return gaps


def _database() -> Check:
    fix_migrate = (
        "Aplica las migraciones: vigil init --yes --managed-db (base de vigil init) "
        "o docker compose run --rm migrate"
    )
    url = get_env("VIGIL_DATABASE_URL")
    if not url:
        return Check(
            "Base de datos",
            "fallo",
            "falta VIGIL_DATABASE_URL",
            "Créala con vigil init --yes --managed-db, o defínela con vigil secret set",
        )
    # Sin connect_timeout, un host que no responde deja doctor colgado minutos.
    engine = sa.create_engine(url, connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as conn:
            conn.execute(sa.text("SELECT 1"))
            try:
                with conn.begin_nested():
                    current = MigrationContext.configure(conn).get_current_revision()
            except sa.exc.DBAPIError:
                current = None  # el rol de la aplicación no lee alembic_version
            gaps = _schema_gaps(conn)
    except sa.exc.SQLAlchemyError as e:
        detail = str(getattr(e, "orig", None) or e).splitlines()[0]
        return Check(
            "Base de datos",
            "fallo",
            f"no conecta: {detail}",
            "Arráncala con vigil init --yes --managed-db (o docker compose up -d --wait db) "
            "y revisa VIGIL_DATABASE_URL",
        )
    finally:
        engine.dispose()
    head = _head()
    if current is not None and current != head:
        return Check(
            "Base de datos", "fallo", f"esquema {current}, el código pide {head}", fix_migrate
        )
    if gaps:
        return Check("Base de datos", "fallo", f"faltan {', '.join(gaps[:5])}", fix_migrate)
    return Check("Base de datos", "ok", f"conectada, esquema {current or 'al día'}")


def _artifacts() -> Check:
    raw = get_env("VIGIL_ARTIFACT_DIR")
    if not raw:
        return Check(
            "Almacén de originales",
            "fallo",
            "falta VIGIL_ARTIFACT_DIR",
            "vigil config set general.artifact_dir <ruta>",
        )
    path = Path(raw).expanduser()
    existing = next((p for p in (path, *path.parents) if p.exists()), None)
    if existing is None or not existing.is_dir() or not os.access(existing, os.W_OK):
        return Check(
            "Almacén de originales",
            "fallo",
            f"{path} no se puede escribir",
            "Elige otra carpeta o revisa sus permisos",
        )
    return Check("Almacén de originales", "ok", str(path))


def _tshark() -> Check:
    if (QUEUE_ROOT / "inbox").is_dir() and (QUEUE_ROOT / "outbox").is_dir():
        return Check("Sandbox de TShark", "ok", f"cola en {QUEUE_ROOT}")
    return Check(
        "Sandbox de TShark",
        "aviso",
        "sin cola de capturas: no se analizarán .pcap",
        "Dentro de Compose: docker compose --profile pcap up -d tshark",
    )


def _key(check_name: str, secret: str, online: bool) -> Check:
    value = get_env(secret)
    if not value:
        if secret in setup.OPTIONAL_KEYS:
            return Check(check_name, "ok", f"sin {secret} (opcional)")
        return Check(check_name, "fallo", f"falta {secret}", f"vigil secret set {secret}")
    if not online:
        return Check(check_name, "ok", f"{secret} definida, sin comprobar")
    try:
        setup.check_key(secret, value)
    except ValueError as e:
        return Check(check_name, "fallo", str(e), f"Cámbiala con vigil secret set {secret}")
    except setup.Unreachable as e:
        return Check(check_name, "aviso", f"no se pudo comprobar: {e}", "Revisa la conexión")
    return Check(check_name, "ok", f"{secret} válida")


def _model(online: bool) -> list[Check]:
    provider = get_env("VIGIL_LLM_PROVIDER", "openrouter")
    model = get_env("VIGIL_LLM_MODEL")
    checks = []
    if provider == "local":
        url = get_env("VIGIL_LOCAL_LLM_URL") or setup.DEFAULT_URL
        api_key = get_env("VIGIL_LOCAL_LLM_API_KEY")
        where = url
    else:
        checks.append(_key("Clave de OpenRouter", "OPENROUTER_API_KEY", online))
        url, api_key, where = None, get_env("OPENROUTER_API_KEY"), "OpenRouter"
    if not model:
        checks.append(
            Check("Modelo", "fallo", "falta VIGIL_LLM_MODEL", "vigil config set llm.model <modelo>")
        )
        return checks
    if not online:
        checks.append(Check("Modelo", "ok", f"{model} en {where}, sin comprobar"))
        return checks
    try:
        setup.check_model(model, setup.list_models(provider, url, api_key))
    except ValueError as e:
        checks.append(Check("Modelo", "fallo", str(e), "vigil config set llm.model <modelo>"))
    except setup.Unreachable as e:
        fix = (
            "Arranca el servidor local (p. ej. ollama serve)"
            if provider == "local"
            else "Revisa la conexión"
        )
        checks.append(
            Check("Modelo", "fallo" if provider == "local" else "aviso", f"{where}: {e}", fix)
        )
    else:
        checks.append(Check("Modelo", "ok", f"{model} en {where}"))
    return checks


def _intel(online: bool) -> list[Check]:
    names = config.from_text("intel.providers", get_env("VIGIL_INTEL_PROVIDERS") or "")
    if not names:
        return [Check("Inteligencia", "ok", "ninguna fuente activada: los IOC no salen")]
    checks = []
    for name in names:
        secret = setup.INTEL.get(str(name).lower())
        if secret is None:
            checks.append(
                Check(
                    f"Inteligencia: {name}",
                    "fallo",
                    "proveedor desconocido",
                    "vigil config set intel.providers otx,virustotal",
                )
            )
        else:
            checks.append(_key(f"Inteligencia: {name}", secret, online))
    return checks


def run(online: bool = True) -> list[Check]:
    """Todas las comprobaciones, en orden. online=False no sale a la red."""
    checks: list[Check] = []
    simple: list[Callable[[], Check]] = [_python, _config, _docker, _database, _artifacts, _tshark]
    for check in simple:
        checks.append(check())
    checks += _model(online)
    checks += _intel(online)
    return checks
