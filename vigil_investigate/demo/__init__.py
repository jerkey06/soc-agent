"""Caso sintético de `vigil demo` (H6-09): fuerza bruta SSH con un acceso posterior.

Los mismos datos que evals/brute-force-malicious, dentro del paquete para que la demo funcione
también instalada con pip. IP de documentación (RFC 5737); nada de esto es real.
"""

from pathlib import Path

DIR = Path(__file__).parent
ALERT = DIR / "alert.json"
LOG = DIR / "auth.log"
