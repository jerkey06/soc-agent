"""Definiciones YAML de playbooks distribuidas con SOC Agent."""

from importlib.resources import files

_BUILTINS = {
    "brute-force": "brute-force.yaml",
    "suspicious-powershell": "suspicious-powershell.yaml",
    "malware-hash": "malware-hash.yaml",
    "suspicious-network-connection": "suspicious-network-connection.yaml",
    "phishing": "phishing.yaml",
}


def builtin_ids() -> tuple[str, ...]:
    return tuple(_BUILTINS)


def builtin_definition(playbook_id: str) -> str:
    """Devuelve el YAML de un playbook que se distribuye con el paquete."""
    return files(__package__).joinpath(_BUILTINS[playbook_id]).read_text(encoding="utf-8")
