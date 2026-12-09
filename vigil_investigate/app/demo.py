"""`vigil demo` (H6-09): investiga el caso sintético incluido en el paquete."""

from sqlalchemy.engine import Connection

from vigil_investigate import demo
from vigil_investigate.app import investigations
from vigil_investigate.evidence.store import ArtifactStore

FILES = (demo.ALERT.name, demo.LOG.name)


def investigate(
    conn: Connection, store: ArtifactStore, analyst: str
) -> investigations.InvestigationRun:
    # Sin fuentes de inteligencia: la demo no saca nada de la máquina.
    return investigations.investigate_alert(
        conn, store, demo.ALERT, [demo.LOG], analyst, intel_providers=[]
    )
