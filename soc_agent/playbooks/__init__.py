"""Definiciones YAML de playbooks distribuidas con SOC Agent."""

from importlib.resources import files

_BUILTINS = {"brute-force": "brute-force.yaml"}


def builtin_definition(playbook_id: str) -> str:
    """Devuelve el YAML de un playbook que se distribuye con el paquete."""
    return files(__package__).joinpath(_BUILTINS[playbook_id]).read_text(encoding="utf-8")
