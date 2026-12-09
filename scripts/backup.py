"""Respaldo conjunto de PostgreSQL y los originales referenciados."""

import argparse
import hashlib
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO, Literal

import psycopg
from psycopg.conninfo import make_conninfo
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from vigil_investigate.settings import get_env, legacy_name

_CHUNK = 1024 * 1024
_DUMP = "database.dump"
_MANIFEST = "manifest.json"


class BackupError(ValueError):
    """Error de respaldo o restauración con un mensaje apto para la terminal."""


class Blob(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)

    @property
    def original(self) -> Path:
        return Path(self.sha256[:2], self.sha256)


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: Literal[1] = 1
    database: Blob
    artifacts: list[Blob]


def _connection_options(url: str) -> dict:
    try:
        database = make_url(url)
    except (ArgumentError, ValueError):
        raise BackupError("VIGIL_DATABASE_URL no tiene un formato válido") from None
    options = database.translate_connect_args(username="user", database="dbname")
    if database.get_backend_name() != "postgresql" or not options.get("dbname"):
        raise BackupError("VIGIL_DATABASE_URL debe indicar una base de PostgreSQL")
    if (
        options.keys() & database.query.keys()
        or "sslpassword" in database.query
        or any(not isinstance(value, str) for value in database.query.values())
    ):
        raise BackupError("Parámetros de conexión duplicados o no admitidos en VIGIL_DATABASE_URL")
    return options | dict(database.query)


def _pg(program: str, options: dict, args: list[str], data: BinaryIO) -> None:
    executable = shutil.which(program)
    if executable is None:
        raise BackupError(f"Instala el cliente PostgreSQL que incluye {program} y agrégalo a PATH")
    public_options = {key: value for key, value in options.items() if key != "password"}
    env = os.environ.copy()
    env.pop("VIGIL_DATABASE_URL", None)
    env.pop(legacy_name("VIGIL_DATABASE_URL"), None)
    if "password" in options:
        env["PGPASSWORD"] = options["password"]
    io = {"stdout": data} if program == "pg_dump" else {"stdin": data}
    result = subprocess.run(
        [executable, "--no-password", "--dbname", make_conninfo(**public_options), *args],
        env=env,
        stderr=subprocess.DEVNULL,
        check=False,
        **io,
    )
    if result.returncode:
        raise BackupError(f"{program} falló (código {result.returncode})")


def _inventory(conn: psycopg.Connection) -> list[Blob]:
    rows = conn.execute(
        "SELECT DISTINCT sha256, size_bytes FROM public.artifact ORDER BY sha256, size_bytes"
    )
    artifacts = [Blob(sha256=sha, size_bytes=size) for sha, size in rows]
    if len({item.sha256 for item in artifacts}) != len(artifacts):
        raise BackupError("Un mismo SHA-256 tiene tamaños distintos en PostgreSQL")
    return artifacts


def _describe(path: Path) -> Blob:
    with path.open("rb") as stream:
        return Blob(
            sha256=hashlib.file_digest(stream, "sha256").hexdigest(),
            size_bytes=os.fstat(stream.fileno()).st_size,
        )


def _copy_verified(root: Path, relative: Path, output: Path, expected: Blob) -> None:
    source = (root / relative).resolve(strict=True)
    if not source.is_relative_to(root) or not source.is_file():
        raise BackupError(f"Archivo fuera del respaldo o del almacén: {relative.as_posix()}")
    output.parent.mkdir(parents=True, exist_ok=True)
    digest, size = hashlib.sha256(), 0
    with source.open("rb") as before, output.open("xb") as after:
        while chunk := before.read(_CHUNK):
            size += len(chunk)
            if size > expected.size_bytes:
                raise BackupError(f"Tamaño incorrecto: {relative.as_posix()}")
            digest.update(chunk)
            after.write(chunk)
    if size != expected.size_bytes or digest.hexdigest() != expected.sha256:
        raise BackupError(f"SHA-256 o tamaño incorrecto: {relative.as_posix()}")


def _new_path(path: Path) -> Path:
    path = path.expanduser().absolute()
    result = path.parent.resolve(strict=True) / path.name
    if result.exists() or result.is_symlink():
        raise BackupError(f"El destino ya existe: {result}")
    return result


@contextmanager
def _new_directory(path: Path) -> Iterator[Path]:
    """Reserva una ruta propia y descarta el contenido parcial si falla la operación."""
    path.mkdir(mode=0o700)
    try:
        yield path
    except BaseException:
        if path.resolve() == path:
            with TemporaryDirectory(prefix=".vigil-backup-", dir=path.parent) as scratch:
                path.rename(Path(scratch) / "incomplete")
        raise


def backup(url: str, artifact_dir: Path, destination: Path) -> Manifest:
    options = _connection_options(url)
    root = artifact_dir.expanduser().resolve(strict=True)
    destination = _new_path(destination)
    if not root.is_dir() or destination.is_relative_to(root):
        raise BackupError("El respaldo debe quedar fuera del almacén de artefactos")
    with _new_directory(destination):
        dump = destination / _DUMP
        # El inventario y pg_dump comparten la misma instantánea aunque se adjunten originales.
        with psycopg.connect(**options) as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            snapshot = conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
            artifacts = _inventory(conn)
            with dump.open("xb") as stream:
                _pg("pg_dump", options, ["--format=custom", "--snapshot", snapshot], stream)
        for item in artifacts:
            _copy_verified(root, item.original, destination / "artifacts" / item.original, item)
        manifest = Manifest(database=_describe(dump), artifacts=artifacts)
        # Un directorio interrumpido carece de manifiesto completo.
        pending = destination / "manifest.tmp"
        pending.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")
        pending.rename(destination / _MANIFEST)
    return manifest


def _check_empty(conn: psycopg.Connection) -> None:
    has_objects = conn.execute("""
        SELECT EXISTS (
            SELECT FROM pg_catalog.pg_namespace
            WHERE NOT starts_with(nspname, 'pg_') AND nspname NOT IN ('information_schema', 'public')
        ) OR EXISTS (
            SELECT FROM pg_catalog.pg_depend
            WHERE refclassid = 'pg_catalog.pg_namespace'::regclass
              AND refobjid = 'public'::regnamespace
        )
        """).fetchone()[0]
    if has_objects:
        raise BackupError("La restauración requiere una base vacía, sin ejecutar las migraciones")


def restore(url: str, bundle: Path, artifact_dir: Path) -> Manifest:
    options = _connection_options(url)
    bundle = bundle.expanduser().resolve(strict=True)
    destination = _new_path(artifact_dir)
    if destination.is_relative_to(bundle):
        raise BackupError("El almacén restaurado debe quedar fuera del respaldo")
    manifest = Manifest.model_validate_json((bundle / _MANIFEST).read_bytes())
    if len({item.sha256 for item in manifest.artifacts}) != len(manifest.artifacts):
        raise BackupError("El manifiesto contiene hashes de artefacto duplicados")

    with psycopg.connect(**options, autocommit=True) as conn:
        if not conn.execute("SELECT pg_try_advisory_lock(733013)").fetchone()[0]:
            raise BackupError("Ya hay una restauración en curso para esta base")
        _check_empty(conn)
        with TemporaryDirectory(prefix=".vigil-restore-", dir=destination.parent) as scratch:
            dump = Path(scratch) / _DUMP
            _copy_verified(bundle, Path(_DUMP), dump, manifest.database)
            with _new_directory(destination):
                for item in manifest.artifacts:
                    output = destination / item.original
                    _copy_verified(bundle, Path("artifacts") / item.original, output, item)
                    output.chmod(stat.S_IREAD)
                (destination / "tmp").mkdir()
                with dump.open("rb") as stream:
                    _pg(
                        "pg_restore",
                        options,
                        ["--single-transaction", "--exit-on-error", "--no-owner"],
                        stream,
                    )
        if sorted(manifest.artifacts, key=lambda item: item.sha256) != _inventory(conn):
            raise BackupError("Los artefactos del manifiesto no coinciden con la base restaurada")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("backup", "restore"))
    parser.add_argument("bundle", type=Path, help="Directorio del respaldo")
    args = parser.parse_args(argv)
    try:
        url = get_env("VIGIL_DATABASE_URL")
        root = get_env("VIGIL_ARTIFACT_DIR")
        if not url or not root:
            raise BackupError("Define VIGIL_DATABASE_URL y VIGIL_ARTIFACT_DIR")
        result = (
            backup(url, Path(root), args.bundle)
            if args.operation == "backup"
            else restore(url, args.bundle, Path(root))
        )
    except ValidationError:
        print("Manifiesto o inventario de artefactos inválido", file=sys.stderr)
        return 2
    except psycopg.Error as exc:
        print(f"PostgreSQL no completó la operación ({type(exc).__name__})", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"Error de respaldo o restauración. {exc}", file=sys.stderr)
        return 2
    print(f"{args.operation}: {len(result.artifacts)} originales verificados")
    return 0


if __name__ == "__main__":
    sys.exit(main())
