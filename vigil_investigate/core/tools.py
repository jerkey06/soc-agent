"""Registro y ejecución controlada de herramientas (diseño técnico §4.1 y §9).

Los permisos se aplican aquí, en código, no en el prompt: una herramienta no registrada o
sin permiso no se ejecuta, diga lo que diga el LLM. Toda llamada, aceptada o rechazada,
queda en el ledger del caso.
"""

import contextvars
import hashlib
import json
import logging
import secrets
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import UTC, datetime
from typing import Any, BinaryIO

import sqlalchemy as sa
from pydantic import ValidationError
from sqlalchemy.engine import Connection

from vigil_investigate.core import intel
from vigil_investigate.core import limits as case_limits
from vigil_investigate.core.events import query_events, scan_events, seen_in_events
from vigil_investigate.domain.events import Event
from vigil_investigate.domain.intel import AggregateVerdict
from vigil_investigate.domain.models import ToolStatus
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.observability import log_context
from vigil_investigate.storage.tables import artifact, evidence, tool_run
from vigil_investigate.tools import artifact as artifact_tool
from vigil_investigate.tools import email as email_tool
from vigil_investigate.tools import ioc as ioc_tool
from vigil_investigate.tools import pcap as pcap_tool
from vigil_investigate.tools.contract import Permission, ToolFn, ToolOutput, ToolResult, ToolSpec
from vigil_investigate.tools.intel import IntelProvider
from vigil_investigate.tools.intel import lookup as intel_tool
from vigil_investigate.tools.ioc import Ioc
from vigil_investigate.tools.logs import query as logs_query
from vigil_investigate.tools.sigma import evaluate as sigma_tool

log = logging.getLogger(__name__)

MAX_ITEMS = 10  # elementos por lista que ve el LLM
MAX_KEYS = 50
MAX_STR = 200
MAX_SUMMARY_BYTES = 4096


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, tuple[ToolSpec, ToolFn]] = {}

    def register(self, spec: ToolSpec, fn: ToolFn) -> None:
        if spec.permission == "restricted":
            raise ValueError(f"{spec.name}: las herramientas restricted no existen en el MVP")
        if spec.name in self._tools:
            raise ValueError(f"{spec.name}: ya está registrada")
        if spec.input_model.model_config.get("extra") != "forbid":
            raise ValueError(f"{spec.name}: input_model debe declarar extra='forbid'")
        self._tools[spec.name] = (spec, fn)

    def get(self, name: str) -> tuple[ToolSpec, ToolFn] | None:
        return self._tools.get(name)

    def specs(self) -> list[ToolSpec]:
        return [spec for spec, _ in self._tools.values()]


def default_registry() -> ToolRegistry:
    """Las herramientas del producto. Cada herramienta nueva se añade aquí."""
    registry = ToolRegistry()
    registry.register(artifact_tool.SPEC, artifact_tool.describe)
    registry.register(email_tool.SPEC, email_tool.analyze)
    registry.register(pcap_tool.SPEC, pcap_tool.analyze)
    registry.register(logs_query.SPEC, logs_query.query)
    registry.register(ioc_tool.SPEC, ioc_tool.extract)
    registry.register(intel_tool.SPEC, intel_tool.lookup)
    registry.register(sigma_tool.SPEC, sigma_tool.evaluate)
    return registry


def bound_summary(value: Any) -> tuple[Any, bool]:
    """Recorta el resumen que verá el LLM. Devuelve (resumen, si se recortó)."""
    cut = False

    def walk(v: Any) -> Any:
        nonlocal cut
        if isinstance(v, str):
            if len(v) > MAX_STR:
                cut = True
                return v[:MAX_STR] + "…"
            return v
        if isinstance(v, list | tuple):
            if len(v) > MAX_ITEMS:
                cut = True
            return [walk(x) for x in v[:MAX_ITEMS]]
        if isinstance(v, dict):
            if len(v) > MAX_KEYS:
                cut = True
            return {str(k)[:MAX_STR]: walk(x) for k, x in list(v.items())[:MAX_KEYS]}
        if v is None or isinstance(v, bool | int | float):
            return v
        return walk(str(v))

    bounded = walk(value)
    if len(json.dumps(bounded, ensure_ascii=False).encode()) > MAX_SUMMARY_BYTES:
        return {"omitido": f"el resumen superó {MAX_SUMMARY_BYTES} bytes"}, True
    return bounded, cut


def _reads_logs(fn: ToolFn, args: Any) -> bool:
    """Herramientas que leen eventos: corren en este hilo, con la conexión del caso."""
    return (
        fn is logs_query.query
        or fn is sigma_tool.evaluate
        or (fn is ioc_tool.extract and args.artifact_id is None)
    )


def _needs_connection(fn: ToolFn, args: Any) -> bool:
    # shortcut: intel.lookup corre en este hilo (caché y cuota en la base) y su tiempo
    # máximo no se aplica; lo acotan MAX_IOCS, los reintentos y la espera de cuota.
    return _reads_logs(fn, args) or fn is intel_tool.lookup


def _new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(6)}"


class _CaseArtifacts:
    """ToolContext: solo los artefactos del caso, por ID. Sin conexión a la base, porque
    la herramienta corre en otro hilo."""

    def __init__(
        self,
        case_id: str,
        by_id: dict[str, str],
        store: ArtifactStore,
        read_page: Callable[[logs_query.QueryIn], logs_query.QueryPage] | None = None,
        intel_access: tuple[Connection, Callable[[], list[IntelProvider]]] | None = None,
        scan: Callable[..., tuple[list[Event], logs_query.Cursor | None]] | None = None,
    ) -> None:
        self.case_id = case_id
        self._by_id = by_id
        self._store = store
        self._read_page = read_page
        self._intel = intel_access
        self._scan = scan

    def open_artifact(self, artifact_id: str) -> BinaryIO:
        sha256 = self._by_id.get(artifact_id)
        if sha256 is None:
            raise LookupError(f"El artefacto {artifact_id} no pertenece al caso {self.case_id}")
        return self._store.open(sha256)

    def query_logs(self, args: logs_query.QueryIn) -> logs_query.QueryPage:
        if self._read_page is None:
            raise PermissionError("la herramienta no tiene acceso a consultas de logs")
        return self._read_page(args)

    def scan_events(
        self, class_uids: frozenset[int], cursor: logs_query.Cursor | None, limit: int
    ) -> tuple[list[Event], logs_query.Cursor | None]:
        if self._scan is None:
            raise PermissionError("la herramienta no tiene acceso a los eventos completos")
        return self._scan(class_uids, cursor, limit)

    def _intel_access(self) -> tuple[Connection, Callable[[], list[IntelProvider]]]:
        if self._intel is None:
            raise PermissionError("la herramienta no tiene acceso a inteligencia de amenazas")
        return self._intel

    def find_ioc(self, ioc_id: str) -> Ioc | None:
        return intel.find_ioc(self._intel_access()[0], self.case_id, ioc_id)

    def lookup_approved(self, ioc_id: str) -> bool:
        return intel.lookup_approved(self._intel_access()[0], self.case_id, ioc_id)

    def intel_available(self) -> bool:
        return bool(self._intel_access()[1]())

    def reputation(self, ioc: Ioc) -> AggregateVerdict:
        conn, providers = self._intel_access()
        local = seen_in_events(conn, self.case_id, ioc)
        return intel.reputation(conn, providers(), ioc, local_evidence=local)


class ToolRunner:
    def __init__(
        self,
        registry: ToolRegistry,
        store: ArtifactStore,
        allowed: frozenset[Permission] = frozenset({"read"}),
        limits: case_limits.Limits | None = None,
        intel_providers: list[IntelProvider] | None = None,
    ) -> None:
        self.registry = registry
        self.store = store
        self.allowed = allowed
        self.limits = limits or case_limits.Limits.from_env()
        self._intel_providers = intel_providers

    def _providers(self) -> list[IntelProvider]:
        # Se leen al usarse: una configuración errónea falla en intel.lookup, no al arrancar.
        if self._intel_providers is None:
            self._intel_providers = intel_tool.providers_from_env()
        return self._intel_providers

    def run(
        self, conn: Connection, case_id: str, tool_name: str, arguments: dict[str, Any]
    ) -> ToolResult:
        """Ejecuta una llamada propuesta (normalmente por el LLM) dentro de la transacción
        de conn. Nunca lanza por errores de la herramienta: los devuelve en el resultado."""
        reason = case_limits.check(conn, case_id, self.limits, "tool")
        if reason:
            result = self._reject(conn, case_id, tool_name, reason)
            case_limits.pause(conn, case_id, reason)
            return result
        found = self.registry.get(tool_name)
        if found is None:
            return self._reject(conn, case_id, tool_name, "herramienta no registrada")
        spec, fn = found
        if spec.permission not in self.allowed:
            return self._reject(
                conn, case_id, tool_name, f"permiso {spec.permission} no autorizado"
            )
        try:
            args = spec.input_model.model_validate(arguments)
            args_json = args.model_dump(mode="json")
            args_hash = hashlib.sha256(ledger.canonical_json(args_json)).hexdigest()
        except ValidationError as e:
            detail = "; ".join(
                f"{'.'.join(map(str, err['loc'])) or 'argumentos'}: {err['msg']}"
                for err in e.errors()[:5]
            )
            return self._reject(conn, case_id, tool_name, f"argumentos no válidos: {detail}")
        except TypeError as e:
            return self._reject(conn, case_id, tool_name, f"argumentos no válidos: {e}")

        run_id = _new_id("TR")
        conn.execute(
            sa.insert(tool_run).values(
                id=run_id,
                investigation_id=case_id,
                tool_name=spec.name,
                tool_version=spec.version,
                arguments=args_json,
                started_at=datetime.now(UTC),
            )
        )
        by_id = dict(
            conn.execute(
                sa.select(artifact.c.id, artifact.c.sha256).where(
                    artifact.c.investigation_id == case_id
                )
            ).all()
        )
        with log_context(case_id=case_id, tool_run_id=run_id):
            started = time.monotonic()

            def read_page(filters: logs_query.QueryIn) -> logs_query.QueryPage:
                return query_events(conn, case_id, filters, spec.timeout_s)

            def scan(classes: frozenset[int], cursor: logs_query.Cursor | None, limit: int):
                return scan_events(conn, case_id, classes, cursor, limit, spec.timeout_s)

            ctx = _CaseArtifacts(
                case_id,
                by_id,
                self.store,
                read_page if _reads_logs(fn, args) else None,
                (conn, self._providers) if fn is intel_tool.lookup else None,
                scan if fn is sigma_tool.evaluate else None,
            )
            out = self._execute(spec, fn, args, ctx)
            log.info(
                "herramienta terminada",
                extra={
                    "tool": spec.name,
                    "status": out.status.value,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                },
            )

        evidence_refs = []
        if out.data is not None:
            content = out.data.model_dump(mode="json")
            ev_id = _new_id("EV")
            sha256 = hashlib.sha256(ledger.canonical_json(content)).hexdigest()
            conn.execute(
                sa.insert(evidence).values(
                    id=ev_id,
                    investigation_id=case_id,
                    tool_run_id=run_id,
                    kind=f"{spec.name}.output",
                    content=content,
                    sha256=sha256,
                    created_at=datetime.now(UTC),
                )
            )
            evidence_refs.append({"id": ev_id, "sha256": sha256})

        conn.execute(
            sa.update(tool_run)
            .where(tool_run.c.id == run_id)
            .values(status=out.status, finished_at=datetime.now(UTC))
        )
        ledger.append(
            conn,
            case_id,
            "tool_run",
            {
                "tool_run_id": run_id,
                "tool": spec.name,
                "version": spec.version,
                "status": out.status.value,
                "arguments_sha256": args_hash,
                "evidence": evidence_refs,
            },
        )

        summary, cut = bound_summary(out.summary)
        limitations = list(out.limitations)
        if cut:
            limitations.append(
                "El resumen está recortado; el resultado completo está en la evidencia"
            )
        return ToolResult(
            tool_run_id=run_id,
            status=out.status,
            evidence_ids=[e["id"] for e in evidence_refs],
            summary=summary,
            limitations=limitations,
        )

    def _execute(self, spec: ToolSpec, fn: ToolFn, args: Any, ctx: _CaseArtifacts) -> ToolOutput:
        def failed(reason: str, exc: bool = False) -> ToolOutput:
            log.warning("%s: %s", spec.name, reason, exc_info=exc, extra={"tool": spec.name})
            return ToolOutput(status=ToolStatus.ERROR, limitations=[reason])

        pool = None
        try:
            if _needs_connection(fn, args):
                # La misma transacción ve los eventos recién ingeridos. PostgreSQL limita la consulta.
                out = fn(args, ctx)
            else:
                pool = ThreadPoolExecutor(max_workers=1)
                # copy_context: los logs de la herramienta conservan case_id y tool_run_id.
                run = contextvars.copy_context().run
                out = pool.submit(run, fn, args, ctx).result(timeout=spec.timeout_s)
        except FutureTimeout:
            # shortcut: el hilo no se puede matar y sigue en segundo plano hasta terminar.
            # Las herramientas pesadas (TShark, H4-01) usan un proceso con su propio límite.
            return failed(f"superó el tiempo máximo de {spec.timeout_s} s")
        except Exception as e:  # noqa: BLE001 — cualquier fallo de la herramienta es un resultado, no un crash
            return failed(f"la herramienta falló ({type(e).__name__})", exc=True)
        finally:
            if pool is not None:
                pool.shutdown(wait=False, cancel_futures=True)

        if not isinstance(out, ToolOutput):
            return failed("la herramienta devolvió un resultado sin el formato ToolOutput")
        if out.data is not None and not isinstance(out.data, spec.output_model):
            return failed(f"la salida no es un {spec.output_model.__name__}")
        if out.data is not None:
            try:
                ledger.canonical_json(out.data.model_dump(mode="json"))
            except TypeError:
                return failed("la salida contiene floats; usa enteros o texto")
        return out

    def _reject(self, conn: Connection, case_id: str, tool_name: str, reason: str) -> ToolResult:
        # Nombre y motivo pueden venir del LLM: se recortan antes de guardarlos.
        reason = reason[:500]
        with log_context(case_id=case_id):
            log.warning("llamada rechazada", extra={"tool": tool_name[:100], "reason": reason})
        ledger.append(conn, case_id, "tool_rejected", {"tool": tool_name[:100], "reason": reason})
        return ToolResult(
            tool_run_id=None,
            status=ToolStatus.ERROR,
            evidence_ids=[],
            summary={},
            limitations=[f"Llamada rechazada: {reason}"],
        )
