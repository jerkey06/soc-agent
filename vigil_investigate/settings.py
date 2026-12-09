"""Lectura de la configuración pública con compatibilidad de instalación."""

import os
from collections.abc import Mapping

SLUG = "vigil"
LEGACY_SLUG = "soc-agent"


def legacy_name(name: str) -> str:
    return "SOC_" + name.removeprefix("VIGIL_") if name.startswith("VIGIL_") else name


def get_env(
    name: str, default: str | None = None, *, environ: Mapping[str, str] = os.environ
) -> str | None:
    """El valor no vacío de VIGIL tiene prioridad sobre su alias anterior."""
    return environ.get(name) or environ.get(legacy_name(name)) or default
