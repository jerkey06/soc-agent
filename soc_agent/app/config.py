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

# Clave del archivo (sección.clave) → variable de entorno que rellena.
KEYS = {
    "general.analyst": "SOC_ANALYST",
    "general.artifact_dir": "SOC_ARTIFACT_DIR",
    "general.data_policy": "SOC_DATA_POLICY",
    "general.internal_domains": "SOC_INTERNAL_DOMAINS",
    "llm.provider": "SOC_LLM_PROVIDER",
    "llm.model": "SOC_LLM_MODEL",
    "llm.local_url": "SOC_LOCAL_LLM_URL",
    "intel.providers": "SOC_INTEL_PROVIDERS",
    "limits.max_tool_calls": "SOC_MAX_TOOL_CALLS",
    "limits.max_tokens": "SOC_MAX_TOKENS",
    "signing.key": "SOC_SIGNING_KEY",
    "signing.public_key": "SOC_SIGNING_PUBLIC_KEY",
    "logs.level": "SOC_LOG_LEVEL",
    "logs.file": "SOC_LOG_FILE",
}
_LISTS = {"general.internal_domains", "intel.providers"}
_INTS = {"limits.max_tool_calls", "limits.max_tokens"}
# En TOML no hay shell que expanda "~".
_PATHS = {"general.artifact_dir", "signing.key", "signing.public_key", "logs.file"}
# Secretos: solo por entorno, .env o `soc secret set` (llavero del sistema, ver keychain).
SECRETS = (
    "SOC_DATABASE_URL",
    "SOC_API_TOKEN",
    "OPENROUTER_API_KEY",
    "SOC_LOCAL_LLM_API_KEY",
    "OTX_API_KEY",
    "VIRUSTOTAL_API_KEY",
)


def config_path(environ: MutableMapping[str, str] = os.environ) -> Path:
    """SOC_CONFIG_FILE, o config.toml en la carpeta de configuración del sistema."""
    if explicit := environ.get("SOC_CONFIG_FILE"):
        return Path(explicit).expanduser()
    home = Path.home()
    if sys.platform == "win32":
        base = Path(environ.get("APPDATA") or home / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    else:
        base = Path(environ.get("XDG_CONFIG_HOME") or home / ".config")
    return base / "soc-agent" / "config.toml"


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
                hint = f" Los secretos van en soc secret set o en el entorno: {', '.join(SECRETS)}."
            else:
                hint = f" Claves válidas: {', '.join(KEYS)}."
            raise ValueError(f"{path}: clave desconocida {key}.{hint}")
        env[KEYS[key]] = _as_env(key, value, path)
    return env


def load(environ: MutableMapping[str, str] = os.environ) -> Path | None:
    """Rellena las variables vacías o sin definir con el archivo. Devuelve su ruta si existe."""
    path = config_path(environ)
    if not path.is_file():
        return None
    for var, value in parse(path).items():
        if not environ.get(var):
            environ[var] = value
    return path
