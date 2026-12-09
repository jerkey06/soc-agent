import io
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from vigil_investigate.app.investigations import _parser
from vigil_investigate.domain.events import AuthActivity, OcsfClass, OcsfStatus, TzSource
from vigil_investigate.tools.logs import records, structured, web_access

_COMMON = b'192.0.2.10 - ana [08/Dec/2026:06:00:00 -0600] "GET /estado HTTP/1.1" 200 42'
_COMBINED = (
    b'2001:db8::7 - - [08/Dec/2026:12:00:01 +0000] "POST /api HTTP/2.0" 404 - '
    b'"https://ref.example/origen" "Synthetic \\"client\\""'
)
_WHEN = "2026-12-08T12:00:00Z"


def parse(name, data, tz=None):
    parser = structured.LogParser("INC-TEST-1", "ART-1", name, tz)
    events = list(parser.parse(io.BytesIO(data)))
    return events, parser.stats


def test_web_common_and_combined_with_original_time_and_line():
    (common, combined), stats = parse(
        web_access.NAME, _COMMON + b"\r\n" + b"desconocido\n" + _COMBINED + b"\n"
    )
    assert (stats.records, stats.unrecognized) == (3, 1)
    assert stats.formats == {"common", "combined"}
    assert common.source_ref == "line:1" and combined.source_ref == "line:3"
    assert common.class_uid == OcsfClass.HTTP_ACTIVITY
    assert common.activity_id == 3 and combined.activity_id == 6
    assert common.user == "ana" and combined.user is None
    assert common.time_utc == datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    assert common.time_original == "08/Dec/2026:06:00:00 -0600"
    assert common.status_id == OcsfStatus.SUCCESS and combined.status_id == OcsfStatus.FAILURE
    assert str(combined.src_ip) == "2001:db8::7"
    assert combined.attributes["http_status"] == 404
    assert combined.attributes["user_agent"] == r"Synthetic \"client\""
    assert "bytes_sent" not in combined.attributes
    assert combined.raw.encode() == _COMBINED


def test_csv_handles_bom_and_multiline_fields_and_tracks_row_starts():
    payload = (
        b"\xef\xbb\xbftimestamp,host,user,src_ip,message,status\r\n"
        b'2026-12-08T06:00:00,app,ana,192.0.2.10,"uno,dos\r\ntres",success\r\n'
        b"2026-12-08T12:00:00Z,corta\r\n"
        b"2026-12-08T12:00:01Z,app,ana,invalid,cuatro,error\r\n"
    )
    (first, last), stats = parse(structured.APP_CSV, payload, timezone(timedelta(hours=-6)))
    assert first.tz_source == TzSource.CONFIGURED
    assert first.time_utc == datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    assert first.source_ref == "line:2" and last.source_ref == "line:5"
    assert first.attributes["message"] == "uno,dos\r\ntres"
    assert last.src_ip is None and last.status_id == OcsfStatus.FAILURE
    assert (stats.records, stats.unrecognized) == (3, 1)


def test_json_lines_skips_malformed_records_without_losing_following_records():
    items, stats = parse(
        structured.APP_JSON,
        b'\n{"timestamp":"2026-12-08T12:00:00","host":"api","message":"a\\u0000b"}\n'
        b'{err}\n{"timestamp":"2026-12-08T12:00:02Z","service":"api"}\n',
    )
    assert [e.source_ref for e in items] == ["line:2", "line:4"]
    assert items[0].attributes["message"] == "a\ufffdb"
    assert items[0].tz_source == TzSource.ASSUMED and items[0].class_uid == OcsfClass.BASE_EVENT
    assert (stats.assumed_tz, stats.unrecognized) == (1, 1)


@pytest.mark.parametrize("wrapper", ["array", "hits", "line"])
def test_wazuh_preserves_record_and_classifies_declared_authentication(wrapper):
    alert = {
        "timestamp": "2026-12-08T06:00:00.750-0600",
        "id": "synthetic-id",
        "agent": {"id": "001", "name": "host-synthetic", "ip": "198.51.100.1"},
        "rule": {"id": "100001", "level": 5, "groups": ["syslog", "authentication_failed"]},
        "data": {"srcip": "192.0.2.15", "dstuser": "ana"},
    }
    generic = {**alert, "rule": {"id": "100002", "level": 12}}
    if wrapper == "array":
        payload = json.dumps([alert, generic], indent=2)
        refs = ["record:1", "record:2"]
    elif wrapper == "hits":
        payload = json.dumps(
            {"hits": {"hits": [{"_source": alert}, {"_source": generic}]}}, indent=2
        )
        refs = ["hit:1", "hit:2"]
    else:
        payload = "\n".join(json.dumps(item) for item in [alert, generic])
        refs = ["line:1", "line:2"]
    (auth, other), stats = parse(structured.WAZUH, payload.encode())
    assert [auth.source_ref, other.source_ref] == refs
    assert auth.host == "host-synthetic" and auth.user == "ana"
    assert str(auth.src_ip) == "192.0.2.15"
    assert auth.time_utc == datetime(2026, 12, 8, 12, 0, 0, 750000, tzinfo=UTC)
    assert auth.class_uid == OcsfClass.AUTHENTICATION
    assert auth.activity_id == AuthActivity.LOGON and auth.status_id == OcsfStatus.FAILURE
    assert other.status_id == OcsfStatus.UNKNOWN and other.class_uid == OcsfClass.BASE_EVENT
    assert other.attributes["rule_level"] == 12
    assert not stats.unrecognized


def test_large_compact_document_and_oversize_limit(monkeypatch):
    payload = json.dumps([{"timestamp": _WHEN, "message": "x" * 300}]).encode()
    monkeypatch.setattr(records, "MAX_RECORD", 64)
    events, stats = parse(structured.APP_JSON, payload)
    assert len(events) == 1 and stats.formats == {"json"}

    monkeypatch.setattr(records, "MAX_DOCUMENT", 128)
    events, stats = parse(structured.APP_JSON, payload)
    assert events == [] and stats.unrecognized == 1
    assert "Documento JSON mayor de 16 MiB" in stats.notes


def test_bound_long_line_and_recover_following_web_record(monkeypatch):
    monkeypatch.setattr(records, "MAX_RECORD", 100)
    events, stats = parse(web_access.NAME, b"x" * 300 + b"\n" + _COMMON)
    assert [item.source_ref for item in events] == ["line:2"]
    assert stats.unrecognized == 1
    assert stats.notes


@pytest.mark.parametrize(
    ("filename", "content", "name"),
    [
        ("auth.json", b'{"__REALTIME_TIMESTAMP":"1", "MESSAGE":"sshd"}', "linux_auth"),
        ("access.log", b"texto previo\r\n" + _COMMON, "web_access"),
        ("app.CSV", b"timestamp,hostname\n", "app_csv"),
        ("app.ndjson", b'{"timestamp":"2026-12-08T12:00:00Z"}', "app_json"),
        ("alerts.json", b'{"rule":{},"agent":{}}', "wazuh"),
        ("export.WAZUH.JSON", b"[]", "wazuh"),
        ("logs.json", b'{"hits":{"hits":[{"_index":"wazuh-alerts-synthetic"}]}}', "wazuh"),
    ],
)
def test_log_detection_uses_saved_original(filename, content, name):
    assert _parser(Path(filename), io.BytesIO(content)) == name
