"""API local con token (H5-10), sobre la misma capa app que la CLI. Datos sintéticos."""

import json
import secrets

import pytest
from fastapi.testclient import TestClient
from test_review import _Workspace

from vigil_investigate.api import server
from vigil_investigate.evidence import signing
from vigil_investigate.evidence.store import ArtifactStore

TOKEN = secrets.token_urlsafe(32)
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ALERT = json.dumps({
    "alert_category": "authentication_failure", "source": "synthetic",
    "rule": "SSH authentication", "source_ip": "203.0.113.7", "target_host": "srv",
    "target_account": "ana",
    "window": {"start": "2026-12-08T12:00:00Z", "end": "2026-12-08T12:01:00Z"},
})  # fmt: skip
LOG = "".join(
    f"2026-12-08T12:00:{n:02d}Z srv sshd[41]: {status} password for ana "
    "from 203.0.113.7 port 22 ssh2\n"
    for n, status in enumerate(["Failed"] * 5 + ["Accepted"])
)


@pytest.fixture
def client(conn, tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIL_ANALYST", "marta")
    for name in ("VIGIL_SIGNING_KEY", "VIGIL_SIGNING_PUBLIC_KEY"):
        monkeypatch.delenv(name, raising=False)
    app = server.create_app(_Workspace(conn, ArtifactStore(tmp_path / "s")), TOKEN)
    return TestClient(app, base_url="http://127.0.0.1")


def _investigate(client):
    files = [("alert", ("alert.json", ALERT)), ("logs", ("../../fuera/auth.log", LOG))]
    response = client.post("/api/v1/cases", files=files, headers=AUTH)
    assert response.status_code == 201, response.text
    return response.json()["case"]["id"]


def test_openapi_describes_vigil():
    info = server.create_app(None, TOKEN).openapi()["info"]
    assert info["title"] == "VIGIL"
    assert "AUTONOMOUS SECURITY INVESTIGATION AGENT" in info["description"]
    assert "Every alert has a story. VIGIL finds it." in info["description"]


def test_token_is_required_and_checked(client):
    assert client.get("/api/v1/playbooks").status_code == 401
    bad = {"Authorization": "Bearer " + "x" * 40}
    assert client.get("/api/v1/playbooks", headers=bad).status_code == 401
    ok = client.get("/api/v1/playbooks", headers=AUTH)
    assert ok.status_code == 200 and {"id": "brute-force", "version": 2} in ok.json()


def test_only_loopback(client):
    # Otro Host (p. ej. DNS rebinding desde un navegador) se rechaza aunque lleve el token.
    assert (
        client.get("/api/v1/cases", headers=AUTH | {"Host": "atacante.example"}).status_code == 400
    )
    for host in ("0.0.0.0", "192.0.2.10", "soc.example"):
        with pytest.raises(ValueError, match="loopback"):
            server.check_loopback(host)
    for host in ("127.0.0.1", "::1", "localhost"):
        server.check_loopback(host)
    with pytest.raises(ValueError, match="32 caracteres"):
        server.create_app(None, "corto")


def test_investigate_review_sign_and_verify(client, tmp_path, monkeypatch):
    case_id = _investigate(client)
    status = client.get(f"/api/v1/cases/{case_id}", headers=AUTH).json()
    assert status["case"]["state"] == "ANALIZADA" and len(status["artifacts"]) == 2
    view = client.get(f"/api/v1/cases/{case_id}/reviews", headers=AUTH).json()
    assert view["escalation_reasons"] == ["success_after.count > 0"]
    assert any(c["id"] == case_id for c in client.get("/api/v1/cases", headers=AUTH).json())

    url = f"/api/v1/cases/{case_id}/reviews"
    assert client.post(url, json={}, headers=AUTH).status_code == 422
    no_reason = client.post(url, json={"classification": "true_positive"}, headers=AUTH)
    assert no_reason.status_code == 422
    no_key = client.post(url, json={"decision": "escalate", "reason": "Acceso"}, headers=AUTH)
    assert no_key.status_code == 422 and "VIGIL_SIGNING_KEY" in no_key.json()["detail"]

    key = tmp_path / "firma.pem"
    signing.generate(key)
    monkeypatch.setenv("VIGIL_SIGNING_KEY", str(key))
    body = {
        "classification": "true_positive",
        "reason": "Acceso no autorizado",
        "decision": "escalate",
    }
    done = client.post(url, json=body, headers=AUTH)
    assert done.status_code == 200, done.text
    assert done.json()["case"]["state"] == "ESCALADA"
    assert done.json()["assessment"]["classification"] == "true_positive"
    again = client.post(url, json={"decision": "approve"}, headers=AUTH)
    assert again.status_code == 409

    integrity = client.get(f"/api/v1/cases/{case_id}/integrity", headers=AUTH).json()
    assert integrity["ok"] and integrity["signed_by"].startswith("sha256:")

    reports_url = f"/api/v1/cases/{case_id}/reports"
    exported = client.post(reports_url, json={"language": "en"}, headers=AUTH)
    assert exported.json()["conclusion"]["classification"] == "true_positive"
    pdf = client.post(reports_url, json={"format": "pdf"}, headers=AUTH)
    assert pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF")


def test_errors_are_mapped(client):
    assert client.get("/api/v1/cases/INC-99999", headers=AUTH).status_code == 404
    bad_alert = client.post(
        "/api/v1/cases", files=[("alert", ("alert.json", "{no es json"))], headers=AUTH
    )
    assert bad_alert.status_code == 422
    # Una IP privada nunca se consulta fuera; no hace falta red para comprobarlo.
    blocked = client.post("/api/v1/intel/lookup", json={"ioc": "10.0.0.5"}, headers=AUTH)
    assert blocked.status_code == 422 and "nunca se consulta" in blocked.json()["detail"]


def test_alert_upload_has_a_size_limit(client, monkeypatch):
    monkeypatch.setattr(server, "MAX_ALERT_BYTES", 10)
    big = client.post("/api/v1/cases", files=[("alert", ("alert.json", ALERT))], headers=AUTH)
    assert big.status_code == 422 and "tamaño máximo" in big.json()["detail"]


def test_cli_refuses_other_hosts_and_missing_token(monkeypatch):
    from typer.testing import CliRunner

    from vigil_investigate.cli.main import app

    runner = CliRunner()
    result = runner.invoke(app, ["api", "--host", "0.0.0.0"])
    assert result.exit_code == 2 and "loopback" in result.output
    monkeypatch.delenv("VIGIL_API_TOKEN", raising=False)
    result = runner.invoke(app, ["api"])
    assert result.exit_code == 2 and "VIGIL_API_TOKEN" in result.output
