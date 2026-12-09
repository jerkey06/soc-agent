"""API FastAPI delgada (H5-10, diseño técnico §8): los mismos casos de uso que la CLI.

Solo llama a vigil_investigate.app. Escucha únicamente en loopback y exige un token Bearer
(VIGIL_API_TOKEN). La identidad del analista es la de quien levanta el servidor (VIGIL_ANALYST o el
usuario del sistema), igual que en la CLI: el token autentica al cliente, no a una persona.
"""

import getpass
import hmac
import ipaddress
import tempfile
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, File, Header, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from vigil_investigate.app import cases, intel, investigations, reports, review, verify
from vigil_investigate.app.workspace import Workspace, required_env
from vigil_investigate.branding import DESCRIPTOR, NAME, TAGLINE
from vigil_investigate.domain.models import Classification, Confidence, Severity
from vigil_investigate.settings import get_env

MIN_TOKEN = 32
MAX_ALERT_BYTES = 1024 * 1024
MAX_UPLOAD_BYTES = 600 * 1024 * 1024  # el PCAP admite hasta 500 MB
_CHUNK = 1024 * 1024
LOOPBACK_HOSTS = ["127.0.0.1", "localhost", "::1", "[::1]"]
_FORMATS = {
    "json": "application/json",
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}


class ReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "escalate", "more"] | None = None
    reason: Annotated[str, Field(max_length=2000)] | None = None
    classification: Classification | None = None
    confidence: Confidence | None = None
    severity: Severity | None = None


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: Literal["json", "pdf", "docx"] = "json"
    language: Literal["es", "en"] = "es"
    confidentiality: Literal["public", "internal", "confidential", "restricted"] = "internal"


class LookupIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ioc: Annotated[str, Field(min_length=1, max_length=4096)]
    allow_params: bool = False


def _analyst() -> str:
    # shortcut: identidad declarada por quien levanta el servidor, como en la CLI; con varios
    # analistas hará falta un token por persona.
    return get_env("VIGIL_ANALYST") or getpass.getuser()


async def _save(upload: UploadFile, folder: Path, index: int, limit: int) -> Path:
    # Solo el nombre base: el cliente no elige dónde se escribe.
    name = Path(upload.filename or "").name or f"archivo-{index}"
    path = folder / f"{index:03d}-{name}"
    size = 0
    with path.open("wb") as out:
        while chunk := await upload.read(_CHUNK):
            size += len(chunk)
            if size > limit:
                raise ValueError(f"{name} supera el tamaño máximo")
            out.write(chunk)
    return path


def create_app(workspace: Workspace, token: str, allowed_hosts: list[str] | None = None) -> FastAPI:
    if len(token) < MIN_TOKEN:
        raise ValueError(f"VIGIL_API_TOKEN debe tener al menos {MIN_TOKEN} caracteres")
    expected = f"Bearer {token}".encode()

    def authorize(authorization: Annotated[str | None, Header()] = None) -> None:
        if authorization is None or not hmac.compare_digest(authorization.encode(), expected):
            raise PermissionError("Token ausente o inválido")

    # Sin /docs ni /redoc: cargan JavaScript de una CDN.
    api = FastAPI(
        title=NAME,
        description=f"{DESCRIPTOR}\n\n{TAGLINE}",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )
    # Rechaza otros Host (DNS rebinding desde un navegador local); no hay CORS.
    api.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts or LOOPBACK_HOSTS)

    def error(status: int):
        async def handler(_: Request, exc: Exception) -> JSONResponse:
            body = {"detail": str(exc)}
            if issues := getattr(exc, "issues", None):
                body["issues"] = [
                    {"code": i.code, "path": i.path, "detail": i.detail} for i in issues
                ]
            return JSONResponse(body, status_code=status)

        return handler

    api.add_exception_handler(PermissionError, error(401))
    api.add_exception_handler(LookupError, error(404))
    api.add_exception_handler(review.TransitionError, error(409))
    api.add_exception_handler(RuntimeError, error(503))  # configuración incompleta
    api.add_exception_handler(ValueError, error(422))

    router = APIRouter(prefix="/api/v1", dependencies=[Depends(authorize)])

    @router.get("/playbooks")
    def playbooks() -> list[dict]:
        return [{"id": pid, "version": v} for pid, v in investigations.list_playbooks()]

    @router.get("/cases")
    def list_cases(limit: int = 50) -> list[dict]:
        with workspace.transaction() as conn:
            return [
                c.model_dump(mode="json") for c in cases.list_cases(conn, max(1, min(limit, 500)))
            ]

    @router.post("/cases", status_code=201)
    async def investigate(
        alert: Annotated[UploadFile, File()],
        logs: Annotated[list[UploadFile], File()] = [],  # noqa: B006 - FastAPI lo copia
        artifact: Annotated[UploadFile | None, File()] = None,
    ) -> dict:
        with tempfile.TemporaryDirectory(prefix="vigil-api-") as folder:
            base = Path(folder)
            alert_path = await _save(alert, base, 0, MAX_ALERT_BYTES)
            log_paths = [await _save(f, base, n, MAX_UPLOAD_BYTES) for n, f in enumerate(logs, 1)]
            artifact_path = await _save(artifact, base, 999, MAX_UPLOAD_BYTES) if artifact else None
            with workspace.transaction() as conn:
                run = investigations.investigate_alert(
                    conn, workspace.store, alert_path, log_paths, _analyst(),
                    artifact_path=artifact_path,
                )  # fmt: skip
            return run.model_dump(mode="json")

    @router.get("/cases/{case_id}")
    def case(case_id: str) -> dict:
        with workspace.transaction() as conn:
            return cases.case_status(conn, case_id).model_dump(mode="json")

    @router.get("/cases/{case_id}/reviews")
    def review_view(case_id: str) -> dict:
        with workspace.transaction() as conn:
            return review.review_summary(conn, case_id).model_dump(mode="json")

    @router.post("/cases/{case_id}/reviews")
    def review_case(case_id: str, body: ReviewIn) -> dict:
        fields = body.model_dump(include={"classification", "confidence", "severity"})
        changes = {k: v for k, v in fields.items() if v is not None}
        if not changes and body.decision is None:
            raise ValueError("Indica una corrección, una decisión o ambas")
        analyst = _analyst()
        with workspace.transaction() as conn:
            if changes:
                correction = review.Correction(reason=body.reason or "", **changes)
                review.correct_case(conn, case_id, analyst, correction)
            if body.decision is not None:
                review.decide_case(conn, case_id, analyst, body.decision, body.reason)
            return review.review_summary(conn, case_id).model_dump(mode="json")

    @router.post("/cases/{case_id}/reports")
    def report(case_id: str, body: ReportIn) -> Response:
        export = {
            "json": reports.export_incident_report_json,
            "pdf": reports.export_incident_report_pdf,
            "docx": reports.export_incident_report_docx,
        }[body.format]
        with workspace.transaction() as conn:
            data = export(
                conn, case_id, language=body.language, confidentiality=body.confidentiality
            )
        return Response(data, media_type=_FORMATS[body.format])

    @router.get("/cases/{case_id}/integrity")
    def integrity(case_id: str) -> dict:
        with workspace.transaction() as conn:
            result = verify.verify_with_env_key(conn, workspace.store, case_id)
        return result.model_dump(mode="json") | {"ok": result.ok}

    @router.post("/intel/lookup")
    def lookup(body: LookupIn) -> dict:
        with workspace.transaction() as conn:
            return intel.check_reputation(conn, body.ioc, body.allow_params).model_dump(mode="json")

    api.include_router(router)
    return api


def check_loopback(host: str) -> None:
    if host == "localhost":
        return
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        raise ValueError(
            f"La API solo escucha en loopback (127.0.0.1, ::1, localhost), no en {host}"
        )


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    """Levanta la API con la configuración del entorno. Bloquea hasta que se detiene."""
    import uvicorn

    check_loopback(host)
    token = required_env("VIGIL_API_TOKEN")
    workspace = Workspace.from_env()
    try:
        uvicorn.run(create_app(workspace, token), host=host, port=port, server_header=False)
    finally:
        workspace.close()
