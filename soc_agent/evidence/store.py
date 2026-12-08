"""Almacén de artefactos direccionado por contenido (diseño técnico §6).

Cada original se guarda una sola vez en <raíz>/<sha[:2]>/<sha>, en solo lectura. Las
herramientas piden artefactos por hash o por ID, nunca por ruta: el hash se valida antes de
construir cualquier ruta, así que no se puede salir de la raíz.
"""

import hashlib
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import BinaryIO

_SHA256 = re.compile(r"[0-9a-f]{64}")
_CHUNK = 1024 * 1024


class ArtifactStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self._tmp = self.root / "tmp"
        self._tmp.mkdir(parents=True, exist_ok=True)

    def _path(self, sha256: str) -> Path:
        if not _SHA256.fullmatch(sha256):
            raise ValueError(f"SHA-256 no válido: {sha256!r}")
        return self.root / sha256[:2] / sha256

    def put(self, source: BinaryIO) -> tuple[str, int]:
        """Copia el flujo al almacén y devuelve (sha256, tamaño). Idempotente."""
        digest, size = hashlib.sha256(), 0
        fd, tmp_name = tempfile.mkstemp(dir=self._tmp)
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as out:
                while chunk := source.read(_CHUNK):
                    digest.update(chunk)
                    out.write(chunk)
                    size += len(chunk)
            sha256 = digest.hexdigest()
            final = self._path(sha256)
            if final.exists():
                tmp.unlink()  # mismo contenido ya guardado
            else:
                final.parent.mkdir(exist_ok=True)
                tmp.chmod(stat.S_IREAD)
                try:
                    os.replace(tmp, final)
                except OSError:
                    if not final.exists():  # otra escritura del mismo contenido ganó la carrera
                        raise
        except BaseException:
            if tmp.exists():
                tmp.chmod(stat.S_IREAD | stat.S_IWRITE)
                tmp.unlink()
            raise
        return sha256, size

    def open(self, sha256: str) -> BinaryIO:
        """Abre un original en modo lectura. FileNotFoundError si no existe."""
        return self._path(sha256).open("rb")

    def verify(self, sha256: str) -> bool:
        """Recalcula el hash del original guardado. FileNotFoundError si no existe."""
        with self.open(sha256) as f:
            return hashlib.file_digest(f, "sha256").hexdigest() == sha256
