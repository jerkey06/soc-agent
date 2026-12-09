"""Secretos en el llavero del sistema, con un archivo privado como respaldo.

Igual que el archivo de configuración, solo rellena variables de entorno vacías o sin definir:
el entorno (y el `.env` de Docker Compose) sigue mandando. El llavero se consulta primero; el
archivo `secrets.toml`, junto a `config.toml`, sirve donde no hay llavero (servidores sin
sesión gráfica, contenedores). Los valores nunca se imprimen ni van al TOML de configuración.
"""

import json
import os
import stat
import sys
import tomllib
from collections.abc import MutableMapping
from pathlib import Path

import keyring
from keyring.errors import KeyringError

from soc_agent.app.config import SECRETS, config_path

SERVICE = "soc-agent"
KEYRING = "llavero"
FILE = "archivo"

# Origen de cada variable que rellenó load(); lo muestra `soc secret list`.
loaded: dict[str, str] = {}


def secrets_path(environ: MutableMapping[str, str] = os.environ) -> Path:
    return config_path(environ).with_name("secrets.toml")


def check_name(name: str) -> str:
    if name not in SECRETS:
        raise ValueError(f"{name} no es un secreto conocido: {', '.join(SECRETS)}")
    return name


def _read_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    # shortcut: en Windows no se revisan las ACL; la carpeta de %APPDATA% ya es del usuario.
    if sys.platform != "win32" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ValueError(f"{path} es legible por otros usuarios; ejecuta: chmod 600 {path}")
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"{path}: TOML no válido: {e}") from None
    for name, value in data.items():
        check_name(name)
        if not isinstance(value, str):
            raise ValueError(f"{path}: {name} debe ser texto")  # noqa: TRY004  # la CLI captura ValueError
    return data


def _write_file(path: Path, data: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # json.dumps produce una cadena básica de TOML válida con todo escapado.
    text = "".join(f"{name} = {json.dumps(value)}\n" for name, value in sorted(data.items()))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    if sys.platform != "win32":
        os.chmod(path, 0o600)  # por si el archivo ya existía con otros permisos


def _keyring_get(name: str) -> str | None:
    return keyring.get_password(SERVICE, name)


def load(environ: MutableMapping[str, str] = os.environ) -> dict[str, str]:
    """Rellena los secretos que faltan en el entorno. Devuelve variable → origen."""
    missing = [name for name in SECRETS if not environ.get(name)]
    if not missing:
        return {}
    found: dict[str, str] = {}
    use_keyring = True
    from_file = _read_file(secrets_path(environ))
    for name in missing:
        value = None
        if use_keyring:
            try:
                value = _keyring_get(name)
            # Un llavero roto o ausente no impide arrancar: se sigue con el archivo.
            except Exception:  # noqa: BLE001
                use_keyring = False
        if value:
            found[name] = KEYRING
        elif value := from_file.get(name):
            found[name] = FILE
        if value:
            environ[name] = value
    loaded.update(found)
    return found


def store(name: str, value: str, environ: MutableMapping[str, str] = os.environ) -> str:
    """Guarda en el llavero o, si no hay, en el archivo privado. Devuelve dónde quedó."""
    check_name(name)
    if not value:
        raise ValueError("El valor no puede estar vacío")
    try:
        keyring.set_password(SERVICE, name, value)
    except KeyringError:
        path = secrets_path(environ)
        _write_file(path, _read_file(path) | {name: value})
        return f"{FILE} {path}"
    return KEYRING


def remove(name: str, environ: MutableMapping[str, str] = os.environ) -> list[str]:
    """Borra el secreto del llavero y del archivo. Devuelve de dónde se borró."""
    check_name(name)
    removed = []
    try:
        keyring.delete_password(SERVICE, name)
        removed.append(KEYRING)
    except KeyringError:  # no estaba o no hay llavero
        pass
    path = secrets_path(environ)
    data = _read_file(path)
    if data.pop(name, None) is not None:
        _write_file(path, data)
        removed.append(FILE)
    return removed


def sources(environ: MutableMapping[str, str] = os.environ) -> dict[str, str]:
    """De dónde viene cada secreto en esta ejecución, sin mostrar su valor."""
    return {
        name: loaded.get(name) or ("entorno" if environ.get(name) else "sin definir")
        for name in SECRETS
    }
