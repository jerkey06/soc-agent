import hashlib
from datetime import UTC, datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv6Address
from zoneinfo import ZoneInfo

import pytest
import sqlalchemy as sa
from pydantic import ValidationError

from vigil_investigate.core import events as event_store
from vigil_investigate.core.events import store_events
from vigil_investigate.domain.events import (
    AuthActivity,
    Event,
    OcsfClass,
    OcsfStatus,
    TzSource,
    event_json,
    normalize_time,
    timezone_limitations,
)
from vigil_investigate.evidence import ledger
from vigil_investigate.storage.tables import artifact, event, investigation

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
SHA = "b" * 64
RAW = "Dec  8 12:00:01 srv sshd[811]: Failed password for root from 203.0.113.7 port 52144 ssh2"


def _event(n=1, **over):
    values = {
        "investigation_id": CASE_ID,
        "artifact_id": "ART-1",
        "source_ref": f"line:{n}",
        "time_utc": datetime(2026, 12, 8, 12, 0, n, tzinfo=UTC),
        "time_original": f"Dec  8 12:00:{n:02d}",
        "tz_source": TzSource.ASSUMED,
        "class_uid": OcsfClass.AUTHENTICATION,
        "activity_id": AuthActivity.LOGON,
        "status_id": OcsfStatus.FAILURE,
        "host": "srv",
        "user": "root",
        "src_ip": "203.0.113.7",
        "process": "sshd",
        "attributes": {"port": 52144, "method": "password"},
        "parser": "linux_auth@1",
        "raw": RAW,
    }
    return Event(**(values | over))


# --- Modelo ---


def test_event_normalizes_to_utc_and_parses_ips():
    e = _event(time_utc=datetime(2026, 12, 8, 7, 0, tzinfo=timezone(timedelta(hours=-5))))
    assert e.time_utc == datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    assert e.time_utc.utcoffset() == timedelta(0)
    assert e.src_ip == IPv4Address("203.0.113.7")
    assert _event(dst_ip="2001:db8::1").dst_ip == IPv6Address("2001:db8::1")


@pytest.mark.parametrize(
    "bad",
    [
        {"src_ip": "999.1.1.1"},
        {"time_utc": datetime(2026, 12, 8, 12, 0)},  # sin zona
        {"attributes": {"score": 0.5}},  # floats no: el digest usa el JSON canónico
        {"desconocido": "x"},
        {"source_ref": "x" * 129},
    ],
)
def test_event_rejects_invalid_values(bad):
    with pytest.raises(ValidationError):
        _event(**bad)


def test_event_is_immutable():
    with pytest.raises(ValidationError):
        _event().user = "otro"


def test_event_json_is_stable_and_excludes_db_id():
    as_json = event_json(_event(id=42))
    assert "id" not in as_json
    assert as_json["time_utc"] == "2026-12-08T12:00:01Z"
    assert as_json["src_ip"] == "203.0.113.7" and as_json["tz_source"] == "assumed"


# --- Hora ---


def test_normalize_time_explicit_offset():
    value = datetime(2026, 12, 8, 13, 0, tzinfo=timezone(timedelta(hours=1)))
    assert normalize_time(value, ZoneInfo("America/Mexico_City")) == (
        datetime(2026, 12, 8, 12, 0, tzinfo=UTC),
        TzSource.EXPLICIT,
    )


def test_normalize_time_configured_zone_with_dst():
    madrid = ZoneInfo("Europe/Madrid")
    assert normalize_time(datetime(2026, 1, 15, 10, 0), madrid) == (
        datetime(2026, 1, 15, 9, 0, tzinfo=UTC),  # invierno, UTC+1
        TzSource.CONFIGURED,
    )
    assert normalize_time(datetime(2026, 7, 15, 10, 0), madrid)[0] == datetime(
        2026,
        7,
        15,
        8,
        0,
        tzinfo=UTC,  # verano, UTC+2
    )


def test_normalize_time_unknown_zone_is_assumed_utc():
    assert normalize_time(datetime(2026, 12, 8, 12, 0)) == (
        datetime(2026, 12, 8, 12, 0, tzinfo=UTC),
        TzSource.ASSUMED,
    )


def test_timezone_limitations_one_per_artifact():
    events = [
        _event(1),
        _event(2),
        _event(3, artifact_id="ART-2"),
        _event(4, artifact_id="ART-3", tz_source=TzSource.EXPLICIT),
    ]
    assert timezone_limitations(events) == [
        "La zona horaria de 2 evento(s) de ART-1 no se conoce; se supuso UTC",
        "La zona horaria de 1 evento(s) de ART-2 no se conoce; se supuso UTC",
    ]
    assert timezone_limitations([_event(tz_source=TzSource.CONFIGURED)]) == []


# --- Con PostgreSQL ---


def _artifact(conn, artifact_id="ART-1", case_id=CASE_ID, sha=SHA):
    conn.execute(
        sa.insert(artifact).values(
            id=artifact_id,
            investigation_id=case_id,
            sha256=sha,
            name="auth.log",
            size_bytes=len(RAW),
            media_type="text/plain",
            added_at=datetime.now(UTC),
        )
    )


def test_store_events_in_batches_with_digest(conn, monkeypatch):
    _artifact(conn)
    monkeypatch.setattr(event_store, "BATCH", 2)
    events = [_event(n) for n in range(1, 6)]
    count, digest = store_events(conn, events)
    assert count == 5 and len(digest) == 64

    rows = conn.execute(
        sa.select(event).where(event.c.investigation_id == CASE_ID).order_by(event.c.time_utc)
    ).all()
    assert len(rows) == 5
    back = Event.model_validate(rows[0]._asdict())
    assert back.id is not None
    assert event_json(back) == event_json(events[0])  # ida y vuelta sin pérdidas

    # El digest depende del contenido y el orden, no de la base.
    assert _digest(events) == digest
    assert _digest(list(reversed(events))) != digest


def _digest(events):
    h = hashlib.sha256()
    for e in events:
        h.update(ledger.canonical_json(event_json(e)) + b"\n")
    return h.hexdigest()


def test_same_record_is_not_ingested_twice(conn):
    _artifact(conn)
    store_events(conn, [_event(1)])
    with pytest.raises(sa.exc.IntegrityError), conn.begin_nested():
        store_events(conn, [_event(1)])
    store_events(conn, [_event(1, parser="linux_auth@2")])  # otra versión del parser sí


def test_artifact_of_another_case_is_rejected(conn):
    now = datetime.now(UTC)
    conn.execute(
        sa.insert(investigation).values(
            id="INC-TEST-2", state="RECIBIDA", created_at=now, updated_at=now
        )
    )
    _artifact(conn, "ART-9", "INC-TEST-2", "c" * 64)
    with pytest.raises(LookupError, match="no pertenece al caso INC-TEST-1"):
        store_events(conn, [_event(artifact_id="ART-9")])


def test_app_role_can_insert_but_not_change_events(conn):
    _artifact(conn)
    conn.execute(sa.text("SET LOCAL ROLE vigil_app"))
    store_events(conn, [_event(1)])
    assert conn.execute(sa.select(sa.func.count()).select_from(event)).scalar_one() >= 1
    for statement in ("UPDATE event SET raw = 'x'", "DELETE FROM event"):
        with pytest.raises(sa.exc.ProgrammingError, match="permission denied"), conn.begin_nested():
            conn.execute(sa.text(statement))
