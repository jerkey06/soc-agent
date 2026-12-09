"""Archivo de configuración de usuario (TOML), por debajo de las variables de entorno.

Precedencia: variable de entorno no vacía > archivo > valor por defecto del código. El archivo
solo rellena las variables que faltan, así que el resto del código sigue leyendo el entorno y
el `.env` de Docker Compose funciona igual que antes. Los secretos nunca van en el archivo.
"""

import os
import sys
import tomllib
from collections.abc import MutableMapping
from pathlib import Path

from vigil_investigate.settings import LEGACY_SLUG, SLUG, get_env

# Clave del archivo (sección.clave) → variable de entorno que rellena.
KEYS = {
    "general.analyst": "VIGIL_ANALYST",
    "general.artifact_dir": "VIGIL_ARTIFACT_DIR",
    "general.data_policy": "VIGIL_DATA_POLICY",
    "general.internal_domains": "VIGIL_INTERNAL_DOMAINS",
    "llm.provider": "VIGIL_LLM_PROVIDER",
    "llm.model": "VIGIL_LLM_MODEL",
    "llm.local_url": "VIGIL_LOCAL_LLM_URL",
    "intel.providers": "VIGIL_INTEL_PROVIDERS",
    "limits.max_tool_calls": "VIGIL_MAX_TOOL_CALLS",
    "limits.max_tokens": "VIGIL_MAX_TOKENS",
    "signing.key": "VIGIL_SIGNING_KEY",
    "signing.public_key": "VIGIL_SIGNING_PUBLIC_KEY",
    "logs.level": "VIGIL_LOG_LEVEL",
    "logs.file": "VIGIL_LOG_FILE",
}
_LISTS = {"general.internal_domains", "intel.providers"}
_INTS = {"limits.max_tool_calls", "limits.max_tokens"}
# En TOML no hay shell que expanda "~".
_PATHS = {"general.artifact_dir", "signing.key", "signing.public_key", "logs.file"}
# Secretos: solo por entorno, .env o `vigil secret set` (llavero del sistema, ver keychain).
SECRETS = (
    "VIGIL_DATABASE_URL",
    "VIGIL_API_TOKEN",
    "OPENROUTER_API_KEY",
    "VIGIL_LOCAL_LLM_API_KEY",
    "OTX_API_KEY",
    "VIRUSTOTAL_API_KEY",
)


def config_path(environ: MutableMapping[str, str] = os.environ) -> Path:
    """VIGIL_CONFIG_FILE, o config.toml en la carpeta de configuración del sistema."""
    if explicit := get_env("VIGIL_CONFIG_FILE", environ=environ):
        return Path(explicit).expanduser()
    home = Path.home()
    if sys.platform == "win32":
        base = Path(environ.get("APPDATA") or home / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        base = Path(environ.get("XDG_CONFIG_HOME") or home / ".config")
    return base / SLUG / "config.toml"


def legacy_config_path(environ: MutableMapping[str, str]) -> Path | None:
    if get_env("VIGIL_CONFIG_FILE", environ=environ):
        return None
    return config_path(environ).parent.with_name(LEGACY_SLUG) / "config.toml"


def _flatten(data: dict, path: Path) -> dict[str, object]:
    flat = {}
    for section, values in data.items():
        if not isinstance(values, dict):
            # ValueError, no TypeError: es un error del archivo del usuario y la CLI lo muestra.
            raise ValueError(f"{path}: '{section}' debe ser una sección ([{section}])")  # noqa: TRY004
        flat.update({f"{section}.{key}": value for key, value in values.items()})
    return flat


def _as_env(key: str, value: object, path: Path) -> str:
    if key in _LISTS and isinstance(value, list) and all(isinstance(v, str) for v in value):
        return ",".join(value)
    # bool es subclase de int: se descarta antes.
    if key in _INTS and isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, str) and key not in _INTS:
        return os.path.expanduser(value) if key in _PATHS else value
    expected = "un entero" if key in _INTS else "una lista de textos" if key in _LISTS else "texto"
    raise ValueError(f"{path}: {key} debe ser {expected}, no {value!r}")


def parse(path: Path) -> dict[str, str]:
    """Lee y valida el archivo; devuelve variable de entorno → valor."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"{path}: TOML no válido: {e}") from None
    env = {}
    for key, value in _flatten(data, path).items():
        if key not in KEYS:
            if any(s in key.upper().replace(".", "_") for s in ("KEY", "TOKEN", "PASSWORD", "URL")):
                hint = (
                    f" Los secretos van en vigil secret set o en el entorno: {', '.join(SECRETS)}."
                )
            else:
                hint = f" Claves válidas: {', '.join(KEYS)}."
            raise ValueError(f"{path}: clave desconocida {key}.{hint}")
        env[KEYS[key]] = _as_env(key, value, path)
    return env


def load(environ: MutableMapping[str, str] = os.environ) -> Path | None:
    """Rellena las variables vacías o sin definir con el archivo. Devuelve su ruta si existe."""
    path = config_path(environ)
    if not path.is_file():
        legacy = legacy_config_path(environ)
        if legacy is None or not legacy.is_file():
            return None
        path = legacy
    for var, value in parse(path).items():
        if not get_env(var, environ=environ):
            environ[var] = value
    return path
