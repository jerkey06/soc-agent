"""Respaldo de originales y restauración opcional en dos bases desechables."""

import hashlib
import os
from pathlib import Path

import psycopg
import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from scripts import backup as operations
from vigil_investigate.app import cases, reports, review
from vigil_investigate.app.verify import verify_case
from vigil_investigate.core import states
from vigil_investigate.core.ingest import ingest
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import signing
from vigil_investigate.evidence.store import ArtifactStore


def test_copy_rejects_same_size_corruption(tmp_path):
    original = b"registro"
    path = tmp_path / "sample"
    path.write_bytes(b"cambiado")
    expected = operations.Blob(
        sha256=hashlib.sha256(original).hexdigest(), size_bytes=len(original)
    )
    dest = tmp_path / "dest"
    with pytest.raises(operations.BackupError, match="SHA-256"), operations._new_directory(dest):
        operations._copy_verified(tmp_path.resolve(), Path(path.name), dest / "sample", expected)
    assert not dest.exists()


def test_backup_refuses_existing_destination(tmp_path):
    existing = tmp_path / "copy"
    existing.mkdir()
    marker = existing / "keep"
    marker.write_text("original", encoding="utf-8")
    with pytest.raises(operations.BackupError, match="destino ya existe"):
        operations.backup("postgresql://local/soc", tmp_path, existing)
    assert marker.read_text(encoding="utf-8") == "original"


def test_restore_rejects_tampered_manifest_before_opening_database(tmp_path):
    bundle = tmp_path / "copy"
    bundle.mkdir()
    (bundle / "manifest.json").write_text(
        '{"version":1,"database":{"sha256":"../../file","size_bytes":0},"artifacts":[]}',
        encoding="utf-8",
    )
    with pytest.raises(operations.ValidationError):
        operations.restore("postgresql://local/soc", bundle, tmp_path / "restored")


def _check_isolated(source_url: str, target_url: str) -> None:
    identities = []
    for url in (source_url, target_url):
        with psycopg.connect(**operations._connection_options(url)) as conn:
            operations._check_empty(conn)
            identities.append(
                conn.execute(
                    "SELECT system_identifier, current_database() FROM pg_control_system()"
                ).fetchone()
            )
    assert identities[0] != identities[1]


def test_backup_round_trip_isolated(tmp_path, monkeypatch):
    source_url = os.getenv("VIGIL_BACKUP_TEST_URL")
    target_url = os.getenv("VIGIL_RESTORE_TEST_URL")
    if not source_url or not target_url:
        pytest.skip("requiere dos bases desechables y los clientes PostgreSQL")
    _check_isolated(source_url, target_url)
    monkeypatch.setenv("VIGIL_DATABASE_URL", source_url)
    config = Config(toml_file=str(Path(__file__).parents[1] / "pyproject.toml"))
    command.upgrade(config, "0011")

    source_engine = sa.create_engine(source_url)
    target_engine = sa.create_engine(target_url)
    store = ArtifactStore(tmp_path / "originals")
    output = tmp_path / "backup"
    restored = tmp_path / "restored"
    key = tmp_path / "review.pem"
    signing.generate(key)
    monkeypatch.setenv("VIGIL_SIGNING_KEY", str(key))

    text = b"2026-12-08T12:00:00Z example sshd[1]: Accepted password for ana from 203.0.113.7 port 22 ssh2\n"
    path = tmp_path / "auth.log"
    try:
        with source_engine.begin() as conn:
            first = states.create(conn).id
            second = states.create(conn).id
            artifact = cases.add_artifact(conn, store, first, path, contents=text)
            cases.add_artifact(conn, store, second, path, contents=text)
            ingest(conn, store, first, artifact.id, "linux_auth")
            for target in (S.PLANIFICADA, S.RECOLECTANDO, S.ANALIZADA):
                states.transition(conn, first, target)
            review.decide_case(conn, first, "ana", "approve")
            signed_report = reports.final_version(conn, first, "es")

        run_tool = operations._pg

        def write_after_snapshot(program, options, args, data):
            if program == "pg_dump":
                with source_engine.begin() as conn:
                    added = states.create(conn).id
                    cases.add_artifact(
                        conn, store, added, path, contents=b"despues de la instantanea"
                    )
            run_tool(program, options, args, data)

        monkeypatch.setattr(operations, "_pg", write_after_snapshot)
        monkeypatch.setenv("VIGIL_ARTIFACT_DIR", str(store.root))
        assert operations.main(["backup", str(output)]) == 0
        files = [path for path in (output / "artifacts").rglob("*") if path.is_file()]
        (blob,) = files
        assert blob.name == artifact.sha256
        assert not (output / key.name).exists()

        blob.write_bytes(b"distinto")
        monkeypatch.setenv("VIGIL_DATABASE_URL", target_url)
        monkeypatch.setenv("VIGIL_ARTIFACT_DIR", str(restored))
        assert operations.main(["restore", str(output)]) == 2
        assert not restored.exists()
        with psycopg.connect(**operations._connection_options(target_url)) as conn:
            operations._check_empty(conn)

        blob.write_bytes(text)
        assert operations.main(["restore", str(output)]) == 0
        restored_store = ArtifactStore(restored)
        with target_engine.connect() as conn:
            assert conn.scalar(sa.text("SELECT version_num FROM alembic_version")) == "0011"
        command.upgrade(config, "head")
        public_key = signing.load_public(key.with_name(key.name + ".pub"))
        with target_engine.connect() as conn:
            assert {item.id for item in cases.list_cases(conn)} == {first, second}
            assert conn.scalar(sa.text("SELECT count(*) FROM event")) == 1
            verified = verify_case(conn, restored_store, first, public_key)
            assert verified.ok and verified.signed_by and verified.artifacts == 1
            assert verify_case(conn, restored_store, second).ok
            assert reports.final_version(conn, first, "es") == signed_report
            assert conn.scalar(
                sa.text("SELECT has_table_privilege('vigil_app', 'ledger_entry', 'INSERT')")
            )
            assert not conn.scalar(
                sa.text("SELECT has_table_privilege('vigil_app', 'ledger_entry', 'UPDATE')")
            )
        monkeypatch.setenv("VIGIL_ARTIFACT_DIR", str(tmp_path / "another-store"))
        assert operations.main(["restore", str(output)]) == 2
        assert not (tmp_path / "another-store").exists()
    finally:
        source_engine.dispose()
        target_engine.dispose()
