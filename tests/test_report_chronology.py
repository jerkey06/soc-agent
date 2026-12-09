"""Los avisos cronológicos son trazables y no corrigen las horas originales."""

from datetime import UTC, datetime, timedelta

from vigil_investigate.reporting.chronology import timeline_warnings
from vigil_investigate.tools.logs.query import LogMatch

_NOW = datetime(2026, 12, 8, 12, tzinfo=UTC)


def _event(number, artifact, original, *, parser="app_json@1", zone="explicit", utc=_NOW):
    return LogMatch(
        id=number,
        artifact_id=artifact,
        source_ref=f"line:{number}",
        parser=parser,
        time_utc=utc,
        time_original=original,
        tz_source=zone,
        class_uid=0,
        activity_id=None,
        status_id=None,
        user=None,
        host=None,
        src_ip=None,
        dst_ip=None,
    )


def test_cross_source_offsets_keep_the_same_instant():
    events = [
        _event(1, "ART-A", "08/Dec/2026:06:00:00 -0600", parser="web_access@1"),
        _event(2, "ART-B", "2026-12-08T14:00:00+02:00"),
        _event(3, "ART-C", "2026-12-08T17:30:00", zone="configured"),
    ]
    before = [event.model_dump() for event in events]
    (warning,) = timeline_warnings(events, "en")
    assert warning.code == "source_offset_difference"
    assert "ART-A UTC-06:00" in warning.detail
    assert "ART-B UTC+02:00" in warning.detail
    assert "ART-C UTC+05:30" in warning.detail
    assert [event.model_dump() for event in events] == before


def test_timeline_marks_disagreement_and_uncertainty_separately():
    events = [
        _event(3, "ART-B", "2026-12-08T12:00:30Z"),
        _event(1, "ART-A", "Dec  8 12:00:00", parser="linux_auth@1", zone="assumed"),
        _event(2, "ART-C", str(int(_NOW.timestamp()) * 1_000_000), parser="linux_auth@1"),
    ]
    by_code = {warning.code: warning.detail for warning in timeline_warnings(events, "es")}
    assert set(by_code) == {"timeline_order", "timestamp_mismatch", "source_time_uncertainty"}
    assert "ART-B:line:3" in by_code["timestamp_mismatch"]
    assert "ART-A" in by_code["source_time_uncertainty"]


def test_offsets_equal_across_sources_do_not_warn():
    events = [
        _event(1, "ART-A", "2026-12-08T12:00:00Z"),
        _event(2, "ART-B", "2026-12-08T12:00:00+00:00"),
        _event(3, "ART-A", "2026-12-08T13:01:00+01:00", utc=_NOW + timedelta(minutes=1)),
        _event(
            4, "ART-B", "2026-12-08T13:01:00", zone="configured", utc=_NOW + timedelta(minutes=1)
        ),
    ]
    assert timeline_warnings(events, "es") == []


def test_configured_syslog_offset_handles_year_boundary():
    utc = datetime(2026, 1, 1, 1, tzinfo=UTC)
    events = [
        _event(1, "ART-A", "2026-01-01T01:00:00Z", utc=utc),
        _event(2, "ART-B", "Dec 31 19:00:00", parser="linux_auth@1", zone="configured", utc=utc),
    ]
    (warning,) = timeline_warnings(events, "es")
    assert warning.code == "source_offset_difference" and "ART-B UTC-06:00" in warning.detail
