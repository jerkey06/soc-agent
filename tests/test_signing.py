"""Versión final inmutable y firma Ed25519 del caso aprobado (H5-06)."""

import base64
import json
from contextlib import contextmanager

import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from vigil_investigate.app import investigations, reports, review, workspace
from vigil_investigate.app.verify import verify_case
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.core import states
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger, signing
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import final_report, investigation

runner = CliRunner()


@pytest.fixture
def key_path(tmp_path, monkeypatch):
    path = tmp_path / "claves" / "firma.pem"
    signing.generate(path)
    monkeypatch.setenv("VIGIL_SIGNING_KEY", str(path))
    monkeypatch.delenv("VIGIL_SIGNING_PUBLIC_KEY", raising=False)
    return path


# --- Sin base de datos ---


def test_generate_never_overwrites(tmp_path):
    path = tmp_path / "k.pem"
    fp = signing.generate(path)
    assert fp.startswith("sha256:") and (tmp_path / "k.pem.pub").exists()
    assert signing.fingerprint(signing.load_public(tmp_path / "k.pem.pub")) == fp
    with pytest.raises(signing.SigningError, match="no se sobrescribe"):
        signing.generate(path)


def test_sign_and_check(tmp_path):
    signing.generate(tmp_path / "a.pem")
    signing.generate(tmp_path / "b.pem")
    a, b = signing.load_private(tmp_path / "a.pem"), signing.load_private(tmp_path / "b.pem")
    case_id, entry_hash = "INC-00001", "ab" * 32
    content = signing.sign(a, case_id, 7, entry_hash)
    assert content["signature_domain"] == "vigil/v2"
    a.public_key().verify(
        base64.b64decode(content["signature"]), f"vigil/v2:{case_id}:7:{entry_hash}".encode()
    )
    assert signing.check(a.public_key(), case_id, content) is None
    assert "otra clave" in signing.check(b.public_key(), "INC-00001", content)
    # La firma no vale para otro caso, otra posición u otro hash.
    for change in ({"signed_seq": 8}, {"signed_hash": "cd" * 32}, {"signature": "!!"}):
        assert signing.check(a.public_key(), "INC-00001", content | change) == (
            "la firma no es válida"
        )
    assert signing.check(a.public_key(), "INC-00002", content) == "la firma no es válida"


def test_historical_signature_still_verifies(tmp_path):
    path = tmp_path / "historical.pem"
    fingerprint = signing.generate(path)
    key = signing.load_private(path)
    case_id, entry_hash = "INC-00421", "12" * 32
    payload = f"soc-agent/v1:{case_id}:8:{entry_hash}".encode()
    historical = {
        "algorithm": "ed25519",
        "key_fingerprint": fingerprint,
        "signed_seq": 8,
        "signed_hash": entry_hash,
        "signature": base64.b64encode(key.sign(payload)).decode(),
    }
    assert signing.check(key.public_key(), case_id, historical) is None
    assert (
        signing.check(key.public_key(), case_id, historical | {"signature_domain": "vigil/v2"})
        == "la firma no es válida"
    )
    for domain in ("unknown", None):
        assert (
            signing.check(key.public_key(), case_id, historical | {"signature_domain": domain})
            == "dominio de firma no soportado"
        )


def test_keys_come_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGIL_SIGNING_KEY", raising=False)
    monkeypatch.delenv("VIGIL_SIGNING_PUBLIC_KEY", raising=False)
    with pytest.raises(signing.SigningError, match="VIGIL_SIGNING_KEY"):
        signing.private_key_from_env()
    assert signing.public_key_from_env() is None
    (tmp_path / "x.pem").write_text("no es una clave")
    monkeypatch.setenv("VIGIL_SIGNING_KEY", str(tmp_path / "x.pem"))
    with pytest.raises(signing.SigningError, match="No se pudo leer"):
        signing.private_key_from_env()


def test_keygen_cli(tmp_path):
    result = runner.invoke(app, ["keygen", str(tmp_path / "firma.pem")])
    assert result.exit_code == 0, result.output
    assert "Huella sha256:" in result.stdout
    again = runner.invoke(app, ["keygen", str(tmp_path / "firma.pem")])
    assert again.exit_code == 2


# --- Con PostgreSQL ---


def _analyzed(conn, tmp_path) -> str:
    tmp_path.mkdir(parents=True, exist_ok=True)
    alert = tmp_path / "alert.json"
    alert.write_text(json.dumps({
        "alert_category": "authentication_failure", "source": "synthetic",
        "rule": "SSH authentication", "source_ip": "203.0.113.7", "target_host": "srv",
        "target_account": "ana",
        "window": {"start": "2026-12-08T12:00:00Z", "end": "2026-12-08T12:01:00Z"},
    }), "utf-8")  # fmt: skip
    log = tmp_path / "auth.log"
    log.write_text(
        "".join(
            f"2026-12-08T12:00:{n:02d}Z srv sshd[41]: {status} password for ana "
            "from 203.0.113.7 port 22 ssh2\n"
            for n, status in enumerate(["Failed"] * 5 + ["Accepted"])
        ),
        "utf-8",
    )
    run = investigations.investigate_alert(conn, ArtifactStore(tmp_path / "s"), alert, [log], "ana")
    return run.case.id


def test_approval_stores_a_signed_final_version(conn, tmp_path, key_path):
    case_id = _analyzed(conn, tmp_path)
    store = ArtifactStore(tmp_path / "s")
    public = signing.load_public(f"{key_path}.pub")
    review.decide_case(conn, case_id, "marta", "approve")

    chain = ledger.entries(conn, case_id)
    final, signature = chain[-2], chain[-1]
    assert (final.entry_type, signature.entry_type) == ("report_final", "report_signature")
    assert set(final.content["reports"]) == {"es", "en"}
    assert signature.content["signed_seq"] == final.seq
    assert signature.content["signed_hash"] == final.entry_hash

    stored = reports.final_version(conn, case_id, "en")
    assert reports.export_incident_report_json(conn, case_id, language="en") == stored
    assert json.loads(stored)["conclusion"]["classification"] == "inconclusive"
    assert reports.export_incident_report_pdf(conn, case_id).startswith(b"%PDF")

    result = verify_case(conn, store, case_id, public)
    assert result.ok and result.signed_by == signing.fingerprint(public)

    # Sin clave pública no se da por buena; con otra clave, tampoco.
    assert "firma sin comprobar" in verify_case(conn, store, case_id).problems[0]
    signing.generate(tmp_path / "otra.pem")
    other = signing.load_public(tmp_path / "otra.pem.pub")
    assert "otra clave" in verify_case(conn, store, case_id, other).problems[0]

    # Alterar la versión final la delata, aunque se recalcule su columna sha256.
    conn.execute(
        sa.update(final_report)
        .where(final_report.c.investigation_id == case_id, final_report.c.language == "es")
        .values(content=stored.replace("inconclusive", "false_positive"), sha256="0" * 64)
    )
    assert verify_case(conn, store, case_id, public).problems == [
        "versión final (es): no coincide con su hash del ledger"
    ]


def test_escalation_is_also_signed_and_the_app_role_cannot_edit_it(conn, tmp_path, key_path):
    case_id = _analyzed(conn, tmp_path)
    review.decide_case(conn, case_id, "marta", "escalate", "Acceso confirmado")
    assert ledger.entries(conn, case_id)[-1].entry_type == "report_signature"
    with conn.begin_nested() as savepoint:
        conn.execute(sa.text("SET LOCAL ROLE vigil_app"))
        with pytest.raises(sa.exc.ProgrammingError, match="permission denied"):
            conn.execute(sa.update(final_report).values(content="{}"))
        savepoint.rollback()


def test_approval_without_key_changes_nothing(conn, tmp_path, monkeypatch):
    monkeypatch.delenv("VIGIL_SIGNING_KEY", raising=False)
    case_id = _analyzed(conn, tmp_path)
    with pytest.raises(signing.SigningError, match="VIGIL_SIGNING_KEY"):
        review.decide_case(conn, case_id, "marta", "approve")
    assert states.get(conn, case_id).state == S.ANALIZADA
    assert reports.final_version(conn, case_id, "es") is None


def test_closed_case_without_final_version_fails_verify(conn, tmp_path):
    case_id = _analyzed(conn, tmp_path)
    conn.execute(
        sa.update(investigation).where(investigation.c.id == case_id).values(state="CERRADA")
    )
    problems = verify_case(conn, ArtifactStore(tmp_path / "s"), case_id).problems
    assert problems == ["caso aprobado sin versión final firmada"]


class _Workspace:
    def __init__(self, conn, store):
        self.conn, self.store = conn, store

    @contextmanager
    def transaction(self):
        with self.conn.begin_nested():
            yield self.conn

    def close(self):
        pass


def test_verify_cli_shows_the_signature(conn, tmp_path, key_path, monkeypatch):
    case_id = _analyzed(conn, tmp_path)
    review.decide_case(conn, case_id, "marta", "approve")
    ws = _Workspace(conn, ArtifactStore(tmp_path / "s"))
    monkeypatch.setattr(workspace.Workspace, "from_env", classmethod(lambda cls: ws))
    monkeypatch.setattr(cli_main.console, "width", 200)
    # Quien verifica solo necesita la pública.
    monkeypatch.delenv("VIGIL_SIGNING_KEY")
    monkeypatch.setenv("VIGIL_SIGNING_PUBLIC_KEY", f"{key_path}.pub")
    result = runner.invoke(app, ["verify", case_id])
    assert result.exit_code == 0, result.output
    assert "versión final firmada con sha256:" in result.stdout
