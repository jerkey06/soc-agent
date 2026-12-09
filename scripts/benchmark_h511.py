"""Mide H5-11 con la base desechable vigil_h511 y el ejecutor TShark de Compose."""

import json
import platform
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event
from time import perf_counter

import sqlalchemy as sa
from pydantic import BaseModel, ConfigDict
from sqlalchemy.engine import Engine

from scripts.check_pcap_worker import pcap, udp
from vigil_investigate.app import captures, cases, investigations
from vigil_investigate.app.verify import verify_case
from vigil_investigate.app.workspace import required_env
from vigil_investigate.core.ingest import ingest
from vigil_investigate.core.tools import ToolRegistry, ToolRunner, default_registry
from vigil_investigate.domain.models import DataPolicy, InvestigationState, ToolStatus
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.pcap.queue import MAX_CAPTURE_BYTES, CaptureStatus
from vigil_investigate.storage.tables import event, investigation, tool_run
from vigil_investigate.tools.contract import ToolOutput, ToolSpec

PCAP_BYTES = 500_000_000
EVENTS = 1_000_000
DEADLINE = 300
PARALLEL_CASES = 3
ORIGIN = datetime(2026, 12, 8, 12, tzinfo=UTC)
LOGIN = "203.0.113.7"


def write_pcap(path: Path, size: int) -> int:
    """Escribe Ethernet/IPv4/UDP sin relleno disperso ni transmisión."""
    header = pcap([])
    record_header = 16
    headers = record_header + len(udp("192.0.2.10", "198.51.100.20", 45000, 9000, b""))
    full_record = headers + 1472
    if size < len(header) + headers:
        raise ValueError("Tamaño insuficiente para una captura")
    remaining = size - len(header)
    count = 0
    frames = {
        full_record: udp("192.0.2.10", "198.51.100.20", 45000, 9000, bytes(1472)),
    }
    with path.open("xb") as stream:
        stream.write(header)
        while remaining:
            record = min(remaining, full_record)
            if 0 < remaining - record < headers:
                record -= headers - (remaining - record)
            frame = frames.get(record)
            if frame is None:
                frame = udp("192.0.2.10", "198.51.100.20", 45000, 9000, bytes(record - headers))
            seconds, micros = divmod(count * 100, 1_000_000)
            length = len(frame)
            stream.write(
                struct.pack("<IIII", int(ORIGIN.timestamp()) + seconds, micros, length, length)
            )
            stream.write(frame)
            count += 1
            remaining -= record
    return count


def measure_capture(root: Path) -> dict:
    sample = root / "ethernet.pcap"
    packets = write_pcap(sample, PCAP_BYTES)
    started = perf_counter()
    result = captures.analyze(sample)
    elapsed = perf_counter() - started
    original_size = sample.stat().st_size
    # Verifica el rechazo de un byte extra sin repetir el análisis de los datos.
    with sample.open("ab") as stream:
        stream.write(b"\x00")
    rejection = captures.analyze(sample)
    return {
        "bytes": original_size,
        "frames_expected": packets,
        "frames_observed": result.packets,
        "status": result.status.value,
        "seconds": elapsed,
        "above_limit_status": rejection.status.value,
        "passed": (
            original_size == PCAP_BYTES == MAX_CAPTURE_BYTES
            and result.status == CaptureStatus.OK
            and result.packets == packets
            and result.analysis is not None
            and rejection.status == CaptureStatus.TOO_LARGE
            and elapsed <= DEADLINE
        ),
    }


def measure_events(engine: Engine, store: ArtifactStore, root: Path) -> dict:
    path = root / "million.log"
    with path.open("x", encoding="utf-8") as stream:
        for number in range(EVENTS):
            time = ORIGIN + timedelta(milliseconds=number)
            stream.write(
                f"{time.isoformat()} lab-ssh sshd[1]: Failed password for sample "
                f"from {LOGIN} port 12345 ssh2\n"
            )

    with engine.begin() as conn:
        case = cases.open_case(conn, "bench", DataPolicy.LOCAL)
        artifact = cases.add_artifact(conn, store, case.id, path)
    started = perf_counter()
    with engine.begin() as conn:
        stats = ingest(conn, store, case.id, artifact.id, "linux_auth")
    elapsed = perf_counter() - started

    with engine.begin() as conn:
        persisted = conn.scalar(
            sa.select(sa.func.count()).select_from(event).where(event.c.investigation_id == case.id)
        )
        relation_bytes = conn.scalar(sa.text("SELECT pg_total_relation_size('public.event')"))
        query_start = perf_counter()
        query = cases.run_tool(
            conn,
            store,
            case.id,
            "logs.query",
            {
                "start_time": (ORIGIN + timedelta(milliseconds=EVENTS - 200)).isoformat(),
                "src_ip": LOGIN,
                "limit": 100,
            },
            intel_providers=[],
        )
        query_seconds = perf_counter() - query_start
        verified = verify_case(conn, store, case.id)
    return {
        "input_bytes": path.stat().st_size,
        "parsed": stats["count"],
        "unrecognized": stats["unrecognized"],
        "persisted": persisted,
        "seconds": elapsed,
        "events_per_second": persisted / elapsed,
        "relation_bytes_including_indexes": relation_bytes,
        "query_seconds": query_seconds,
        "query_status": query.status.value,
        "query_count": query.summary.get("count"),
        "query_has_cursor": query.summary.get("next_cursor") is not None,
        "integrity_ok": verified.ok,
        "passed": (
            stats["count"] == persisted == EVENTS
            and stats["unrecognized"] == 0
            and query.status == ToolStatus.OK
            and query.summary.get("count") == 100
            and query.summary.get("next_cursor") is not None
            and verified.ok
        ),
    }


def measure_investigations(engine: Engine, store: ArtifactStore, fixture: Path) -> dict:
    barrier = Barrier(PARALLEL_CASES, timeout=20)

    def investigate() -> tuple:
        with engine.begin() as conn:
            backend = conn.scalar(sa.text("SELECT pg_backend_pid()"))
            barrier.wait()
            started = perf_counter()
            result = investigations.investigate_alert(
                conn,
                store,
                fixture / "alert.json",
                [fixture / "auth.log"],
                "bench",
                intel_providers=[],
            )
        return result.case, backend, started, perf_counter()

    with ThreadPoolExecutor(max_workers=PARALLEL_CASES) as pool:
        jobs = [pool.submit(investigate) for _ in range(PARALLEL_CASES)]
        completed = [job.result() for job in jobs]

    ids = [case.id for case, _, _, _ in completed]
    unique_backends = len({backend for _, backend, _, _ in completed})
    overlap = min(end for _, _, _, end in completed) - max(start for _, _, start, _ in completed)
    with engine.connect() as conn:
        verified = all(verify_case(conn, store, case.id).ok for case, _, _, _ in completed)
        tool_times = conn.execute(
            sa.select(tool_run.c.tool_name, tool_run.c.started_at, tool_run.c.finished_at).where(
                tool_run.c.investigation_id.in_(ids)
            )
        )
        max_by_tool: dict[str, float] = {}
        for name, start, end in tool_times:
            if end is not None:
                max_by_tool[name] = max(max_by_tool.get(name, 0), (end - start).total_seconds())
    return {
        "completed": len(ids),
        "distinct_cases": len(set(ids)),
        "distinct_connections": unique_backends,
        "states": [case.state.value for case, _, _, _ in completed],
        "case_seconds": [end - start for _, _, start, end in completed],
        "shared_overlap_seconds": overlap,
        "slowest_seconds_by_tool": max_by_tool,
        "integrity_ok": verified,
        "passed": (
            len(set(ids)) == unique_backends == PARALLEL_CASES
            and overlap > 0
            and all(case.state == InvestigationState.ANALIZADA for case, _, _, _ in completed)
            and verified
            and bool(max_by_tool)
            and max(max_by_tool.values()) <= DEADLINE
        ),
    }


class Empty(BaseModel):
    model_config = ConfigDict(extra="forbid")


def measure_deadline(engine: Engine, store: ArtifactStore, release: Event) -> dict:
    ended = Event()

    def wait_for_release(args, context):
        try:
            release.wait(DEADLINE + 60)
            return ToolOutput(status=ToolStatus.OK)
        finally:
            ended.set()

    registry = ToolRegistry()
    registry.register(
        ToolSpec(
            name="bench.wait",
            version="1",
            description="Sonda sintética de tiempo máximo",
            permission="read",
            input_model=Empty,
            output_model=Empty,
            timeout_s=DEADLINE,
        ),
        wait_for_release,
    )
    runner = ToolRunner(registry, store, intel_providers=[])
    with engine.begin() as conn:
        case = cases.open_case(conn, "bench", DataPolicy.LOCAL)
        started = perf_counter()
        try:
            result = runner.run(conn, case.id, "bench.wait", {})
            seconds = perf_counter() - started
            pending = not ended.is_set()
        finally:
            release.set()
    specs = {spec.name: spec.timeout_s for spec in default_registry().specs()}
    return {
        "configured_tool_timeouts_seconds": specs,
        "configured_probe_seconds": DEADLINE,
        "probe_seconds": seconds,
        "status": result.status.value,
        "message": result.limitations,
        "thread_pending_when_result_returned": pending,
        "passed": (
            max(specs.values()) <= DEADLINE
            and result.status == ToolStatus.ERROR
            and "superó el tiempo máximo" in " ".join(result.limitations)
            and DEADLINE <= seconds <= DEADLINE + 5
            and pending
            and ended.wait(5)
        ),
    }


def main() -> int:
    url = sa.make_url(required_env("VIGIL_DATABASE_URL"))
    if url.database != "vigil_h511":
        raise ValueError("El arnés requiere la base desechable vigil_h511")
    engine = sa.create_engine(url)
    try:
        with engine.connect() as conn:
            if conn.scalar(sa.select(investigation.c.id).limit(1)) is not None:
                raise ValueError("El arnés requiere una base recién migrada, sin casos")
            postgres = conn.scalar(sa.text("SHOW server_version"))
        store = ArtifactStore(Path(required_env("VIGIL_ARTIFACT_DIR")))
        fixture = Path("evals/brute-force-malicious")
        with (
            TemporaryDirectory(prefix="vigil-h511-") as work,
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            release = Event()
            deadline = pool.submit(measure_deadline, engine, store, release)
            try:
                print("Midiendo PCAP de 500 MB y el plazo de herramienta", file=sys.stderr)
                pcap_results = measure_capture(Path(work))
                print("Ingiriendo un millón de eventos", file=sys.stderr)
                event_results = measure_events(engine, store, Path(work))
                print("Ejecutando tres investigaciones simultáneas", file=sys.stderr)
                parallel_results = measure_investigations(engine, store, fixture)
                result = {
                    "environment": {"postgresql": postgres, "python": platform.python_version()},
                    "pcap": pcap_results,
                    "events": event_results,
                    "parallel": parallel_results,
                    "deadline": deadline.result(),
                }
            finally:
                release.set()
    finally:
        engine.dispose()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return int(not all(result[key]["passed"] for key in ("pcap", "events", "parallel", "deadline")))


if __name__ == "__main__":
    sys.exit(main())
