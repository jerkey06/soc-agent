"""Consultas defensivas de eventos normalizados y sus referencias de origen."""

from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa
from pydantic import ValidationError

from vigil_investigate.app.cases import run_tool
from vigil_investigate.core.events import store_events
from vigil_investigate.domain.events import Event
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import artifact, evidence, investigation
from vigil_investigate.tools.logs.query import QueryIn

CASE = "INC-TEST-1"
OTHER = "INC-TEST-2"
NOW = datetime(2026, 12, 8, 12, tzinfo=UTC)


@pytest.mark.parametrize(
    "arguments",
    [
        {"ip": "no-es-ip"},
        {"start_time": "2026-12-08T12:00:00"},
        {"start_time": NOW, "end_time": NOW - timedelta(hours=1)},
        {"limit": 0},
        {"limit": 101},
        {"cursor": {"time_utc": NOW, "id": -1}},
        {"case_id": OTHER},
    ],
)
def test_invalid_query_arguments(arguments):
    with pytest.raises(ValidationError):
        QueryIn.model_validate(arguments)


@pytest.fixture
def sample_logs(conn):
    conn.execute(
        sa.insert(investigation).values(id=OTHER, state="RECIBIDA", created_at=NOW, updated_at=NOW)
    )
    for case, item, digest in [(CASE, "ART-1", "a" * 64), (OTHER, "ART-2", "b" * 64)]:
        conn.execute(
            sa.insert(artifact).values(
                id=item,
                investigation_id=case,
                sha256=digest,
                name="auth.log",
                size_bytes=1,
                media_type="text/plain",
                added_at=NOW,
            )
        )

    def entry(line, case=CASE, item="ART-1", **overrides):
        fields = {
            "investigation_id": case,
            "artifact_id": item,
            "source_ref": f"line:{line}",
            "parser": "linux_auth@1",
            "time_utc": NOW,
            "time_original": NOW.isoformat(),
            "tz_source": "explicit",
            "class_uid": 3002,
            "activity_id": 1,
            "status_id": 2,
            "host": "srv",
            "user": "ana",
            "src_ip": "203.0.113.7",
            "raw": "registro original sintético",
        }
        return Event.model_validate(fields | overrides)

    store_events(
        conn,
        [
            entry(1),
            entry(2, src_ip=None, dst_ip="203.0.113.7"),
            entry(3, host="otro"),
            entry(4, user="bea"),
            entry(5, time_utc=NOW + timedelta(hours=1)),
            entry(6, src_ip="2001:db8::1"),
            entry(7, OTHER, "ART-2"),
        ],
    )


def test_logs_query_filters_cursor_and_origin(conn, sample_logs, tmp_path):
    store = ArtifactStore(tmp_path)
    filters = {
        "user": "ana",
        "host": "srv",
        "ip": "203.0.113.7",
        "start_time": NOW.isoformat(),
        "end_time": (NOW + timedelta(hours=1)).isoformat(),
        "limit": 1,
    }
    conn.execute(sa.text("SET LOCAL statement_timeout = '5s'"))

    def page(args):
        result = run_tool(conn, store, CASE, "logs.query", args)
        row = conn.execute(
            sa.select(evidence.c.content).where(evidence.c.id == result.evidence_ids[0])
        ).scalar_one()
        return result, row

    first, first_page = page(filters)
    next_cursor = first.summary["next_cursor"]
    assert first.status == "ok" and next_cursor == first_page["next_cursor"]
    assert first_page["events"][0]["source_ref"] == "line:1"
    assert first_page["events"][0]["artifact_id"] == "ART-1"
    assert first_page["events"][0]["status_id"] == 2
    assert "raw" not in first.summary["preview"][0]

    second, second_page = page(filters | {"cursor": next_cursor})
    assert second.status == "ok" and second.summary["next_cursor"] is None
    assert [item["source_ref"] for item in second_page["events"]] == ["line:2"]

    ipv6, ipv6_page = page({"ip": "2001:db8::1"})
    assert ipv6.summary["count"] == 1
    assert ipv6_page["events"][0]["source_ref"] == "line:6"

    empty, empty_page = page({"user": "nadie"})
    assert empty.status == "no_results" and empty_page == {"events": [], "next_cursor": None}
    assert conn.execute(sa.text("SHOW statement_timeout")).scalar_one() == "5s"
    chain = ledger.entries(conn, CASE)
    assert len(chain) == 4 and ledger.verify_chain(chain) == []
