import io
import json
import logging
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from pydantic import BaseModel, ConfigDict

from vigil_investigate import observability
from vigil_investigate.core.tools import ToolRegistry, ToolRunner, default_registry
from vigil_investigate.domain.models import ToolStatus
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.observability import log_context, redact, secrets_from_env
from vigil_investigate.storage.tables import artifact
from vigil_investigate.tools.contract import ToolSpec

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
SHA = "a" * 64


@pytest.fixture
def logs(monkeypatch):
    """Handler JSON sobre un buffer; devuelve una función que lee las líneas emitidas."""
    monkeypatch.setenv("VIGIL_LOG_LEVEL", "INFO")
    monkeypatch.delenv("VIGIL_LOG_FILE", raising=False)
    monkeypatch.setenv("VIGIL_APP_PASSWORD", "clave-de-la-app-123")
    buf = io.StringIO()
    observability.configure(buf)
    yield lambda: [json.loads(line) for line in buf.getvalue().splitlines()]
    logger = logging.getLogger(observability.LOGGER)
    for h in list(logger.handlers):
        logger.removeHandler(h)
    observability._known_secrets.clear()


# --- Redacción ---


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("postgresql+psycopg://vigil_app_user:s3creta@db:5432/soc", "s3creta"),
        ("password=hunter2 user=ana", "hunter2"),
        ('{"api_key": "abc123xyz"}', "abc123xyz"),
        ("DB_PASSWORD: 'x9y8z7'", "x9y8z7"),
        ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        # Los valores con forma de clave real se arman por partes para que el escáner de
        # secretos de la CI no los confunda con credenciales.
        ("-H 'Authorization: " + "Bearer tok.en-123'", "tok.en-123"),
        ("llamada con Bearer abcdefghijkl", "abcdefghijkl"),
        ("clave sk-" + "ant-api03-AbCdEfGhIjKlMnOpQrSt en el error", "AbCdEfGhIjKlMnOpQrSt"),
        ("aws AK" + "IA" + "ABCDEFGHIJKLMNOP", "ABCDEFGHIJKLMNOP"),
        ("gh gh" + "p_" + "A1" * 18, "A1" * 18),
        ("jwt ey" + "JhbGciOi.ey" + "JzdWIiOi.firmaFirma", "firmaFirma"),
        (
            "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow\n-----END RSA " + "PRIVATE KEY-----",
            "MIIEow",
        ),
    ],
)
def test_redact_removes_secrets(text, secret):
    assert secret not in redact(text)
    assert "***" in redact(text) or "redactad" in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        f"sha256 {SHA}",
        "input_tokens=1200 output_tokens=300",
        "INC-00001 TR-0123456789ab EV-0123456789ab",
        "Failed password for root from 10.0.0.5 port 22",
        "postgresql+psycopg://db:5432/soc",
    ],
)
def test_redact_keeps_ordinary_text(text):
    assert redact(text) == text


def test_secrets_from_env():
    env = {
        "VIGIL_APP_PASSWORD": "clave-larga",
        "OPENAI_API_KEY": "corta",  # menos de 6 caracteres: daría falsos positivos
        "VIGIL_DATABASE_URL": "postgresql://u:clave-url@db/x",
        "VIGIL_ARTIFACT_DIR": "/home/vigil/artifacts",
    }
    assert secrets_from_env(env) == ["clave-larga", "clave-url"]


# --- Formato y contexto ---


def test_json_line_with_context_extras_and_known_secret(logs):
    log = logging.getLogger("vigil_investigate.prueba")
    with log_context(case_id="INC-00007"), log_context(tool_run_id="TR-1"):
        log.info(
            "conectando con %s",
            "postgresql://u:x@db/x",
            extra={"db_password": "nada", "input_tokens": 5, "detalle": "clave-de-la-app-123"},
        )
    log.info("fuera del caso")
    first, second = logs()
    assert first["msg"] == "conectando con postgresql://u:***@db/x"
    assert (first["case_id"], first["tool_run_id"], first["level"]) == ("INC-00007", "TR-1", "INFO")
    assert first["db_password"] == "***" and first["input_tokens"] == 5
    assert first["detalle"] == "***"  # valor de VIGIL_APP_PASSWORD
    assert "case_id" not in second
    datetime.fromisoformat(first["ts"])


def test_exception_text_is_redacted(logs):
    try:
        raise RuntimeError("falló con password=hunter2")
    except RuntimeError:
        logging.getLogger("vigil_investigate.prueba").warning("error", exc_info=True)
    (line,) = logs()
    assert "RuntimeError" in line["exc"] and "hunter2" not in line["exc"]


def test_level_comes_from_env(logs, monkeypatch):
    monkeypatch.setenv("VIGIL_LOG_LEVEL", "WARNING")
    buf = io.StringIO()
    observability.configure(buf)
    logging.getLogger("vigil_investigate.prueba").info("no se ve")
    assert buf.getvalue() == ""
    monkeypatch.setenv("VIGIL_LOG_LEVEL", "MUCHO")
    with pytest.raises(ValueError, match="VIGIL_LOG_LEVEL"):
        observability.configure(buf)


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


def test_tool_logs_keep_context_in_worker_thread(logs, tmp_path):
    def noisy(args, ctx):
        logging.getLogger("vigil_investigate.tools.prueba").info("dentro de la herramienta")
        raise ValueError("token=abc123 roto")

    spec = ToolSpec(
        name="prueba.ruido",
        version="1",
        description="d",
        permission="read",
        input_model=_In,
        output_model=_In,
        timeout_s=5,
    )
    runner = ToolRunner(ToolRegistry(), ArtifactStore(tmp_path))
    with log_context(case_id="INC-00009", tool_run_id="TR-9"):
        out = runner._execute(spec, noisy, _In(), None)
    assert out.status is ToolStatus.ERROR
    inner, failure = logs()
    assert (inner["case_id"], inner["tool_run_id"]) == ("INC-00009", "TR-9")
    assert failure["level"] == "WARNING" and failure["tool"] == "prueba.ruido"
    assert "ValueError" in failure["exc"] and "abc123" not in failure["exc"]


# --- Con PostgreSQL ---


def test_tool_run_is_logged_with_case_and_run_ids(conn, tmp_path, logs):
    store = ArtifactStore(tmp_path)
    sha, size = store.put(io.BytesIO(b"hola"))
    conn.execute(
        sa.insert(artifact).values(
            id="ART-1",
            investigation_id=CASE_ID,
            sha256=sha,
            name="a.txt",
            size_bytes=size,
            media_type="application/octet-stream",
            added_at=datetime.now(UTC),
        )
    )
    runner = ToolRunner(default_registry(), store)
    result = runner.run(conn, CASE_ID, "artifact.describe", {"artifact_id": "ART-1"})
    runner.run(conn, CASE_ID, "no.existe", {})
    done, rejected = logs()
    assert done["msg"] == "herramienta terminada" and done["status"] == "ok"
    assert (done["case_id"], done["tool_run_id"]) == (CASE_ID, result.tool_run_id)
    assert isinstance(done["duration_ms"], int)
    assert rejected["msg"] == "llamada rechazada" and rejected["case_id"] == CASE_ID
    assert rejected["reason"] == "herramienta no registrada"
