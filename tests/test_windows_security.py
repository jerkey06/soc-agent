"""Parser windows_security con eventos sintéticos (IPs de documentación RFC 5737)."""

import io
import json
import struct
import zlib
from datetime import UTC, datetime
from ipaddress import IPv4Address

import pytest
import sqlalchemy as sa

from vigil_investigate.app.cases import add_artifact
from vigil_investigate.core.ingest import ingest
from vigil_investigate.domain.events import AuthActivity, OcsfStatus, TzSource
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import event
from vigil_investigate.tools.logs import windows_security
from vigil_investigate.tools.logs.windows_security import PARSER, Options, WindowsSecurityParser

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def _xml(event_id=4625, record_id=1001, user="admin", ip="203.0.113.7", port="52144",
         provider="Microsoft-Windows-Security-Auditing", time="2026-12-08T12:00:01.1234567Z"):  # fmt: skip
    data = {
        "SubjectUserName": "-",
        "TargetUserName": user,
        "TargetDomainName": "CORP",
        "LogonType": "3",
        "WorkstationName": "WS01",
        "AuthenticationPackageName": "NTLM",
        "IpAddress": ip,
        "IpPort": port,
        "ProcessName": "-",
    }
    if event_id == 4625:
        data |= {"Status": "0xc000006d", "SubStatus": "0xc000006a", "FailureReason": "%%2313"}
    fields = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return (
        f'<Event xmlns="{NS}"><System><Provider Name="{provider}"/>'
        f"<EventID>{event_id}</EventID><EventRecordID>{record_id}</EventRecordID>"
        f'<TimeCreated SystemTime="{time}"/><Computer>dc01.corp.example</Computer></System>'
        f"<EventData>{fields}</EventData></Event>"
    )


def _parse(data: bytes):
    parser = WindowsSecurityParser(Options(CASE_ID, "ART-1"))
    return list(parser.parse(io.BytesIO(data))), parser.stats


def test_xml_export_4625_and_4624():
    doc = (
        '<?xml version="1.0" encoding="utf-8"?>\n<Events>'
        + _xml()
        + _xml(4624, 1002, user="alice", ip="-", port="0")
        + _xml(4634, 1003)  # cierre de sesión: fuera de alcance
        + _xml(4625, 1004, provider="Otro-Proveedor")
        + "</Events>"
    )
    events, stats = _parse(doc.encode())
    assert [e.status_id for e in events] == [OcsfStatus.FAILURE, OcsfStatus.SUCCESS]
    assert stats.records == 4 and stats.skipped == 2 and stats.unrecognized == 0
    assert stats.formats == {"xml"}

    failed, ok = events
    assert failed.source_ref == "record:1001" and failed.parser == PARSER
    assert failed.time_utc == datetime(2026, 12, 8, 12, 0, 1, 123456, tzinfo=UTC)
    assert failed.time_original == "2026-12-08T12:00:01.1234567Z"
    assert failed.tz_source is TzSource.EXPLICIT
    assert failed.activity_id == AuthActivity.LOGON
    assert failed.user == "admin" and failed.host == "dc01.corp.example"
    assert failed.src_ip == IPv4Address("203.0.113.7") and failed.process is None
    assert failed.attributes == {
        "event_id": 4625, "record_id": 1001, "domain": "CORP", "logon_type": 3,
        "workstation": "WS01", "auth_package": "NTLM", "status": "0xc000006d",
        "sub_status": "0xc000006a", "failure_reason": "%%2313", "port": 52144,
    }  # fmt: skip
    assert "TargetUserName" in failed.raw
    assert ok.user == "alice" and ok.src_ip is None and "port" not in ok.attributes
    assert stats.limitations("ART-1") == [
        "2 registros de ART-1 no son 4624/4625 de Microsoft-Windows-Security-Auditing"
        + " y no se analizaron"
    ]


def test_loose_events_utf16_and_duplicate_record_ids():
    doc = _xml() + "\n" + _xml()  # Get-WinEvent | ToXml, sin raíz común
    events, _ = _parse(doc.encode("utf-16"))
    assert [e.source_ref for e in events] == ["record:1001", "record:1001#2"]


def test_broken_xml_is_counted_not_fatal():
    events, stats = _parse((_xml() + "<Event><System>").encode())
    assert len(events) == 1 and stats.unrecognized == 1
    assert stats.limitations("ART-1")[0].startswith("1 de 2 registros (o bloques EVTX)")


def test_bad_fields():
    doc = (
        "<Events>"
        + _xml(ip="not-an-ip")
        + _xml(record_id=1, time="ayer")
        + _xml(record_id=2, time="2026-12-08T12:00:00")
        + "</Events>"
    )
    events, stats = _parse(doc.encode())
    assert len(events) == 1 and events[0].attributes["ip_raw"] == "not-an-ip"
    assert stats.unrecognized == 2  # hora ilegible y hora sin zona


def test_jsonl_evtx_dump_shape():
    def row(event_id, record_id, user):
        return {
            "Event": {
                "#attributes": {"xmlns": NS},
                "System": {
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                    "EventID": {"#attributes": {"Qualifiers": ""}, "#text": event_id},
                    "EventRecordID": record_id,
                    "TimeCreated": {"#attributes": {"SystemTime": "2026-12-08T12:00:01.000000Z"}},
                    "Computer": "dc01.corp.example",
                },
                "EventData": {
                    "TargetUserName": user,
                    "IpAddress": "198.51.100.4",
                    "IpPort": 0,
                    "LogonType": 10,
                },
            }
        }

    text = "\n".join(json.dumps(r) for r in [row(4625, 7, "root"), row(4624, 8, "bob")])
    events, stats = _parse(("﻿" + text + "\n[1, 2]\n{roto\n").encode())
    assert [(e.source_ref, e.user, e.status_id) for e in events] == [
        ("record:7", "root", OcsfStatus.FAILURE),
        ("record:8", "bob", OcsfStatus.SUCCESS),
    ]
    assert events[0].attributes["logon_type"] == 10 and "port" not in events[0].attributes
    assert stats.formats == {"jsonl"} and stats.unrecognized == 2


class _FakeRecord:
    def __init__(self, xml):
        self._xml = xml

    def xml(self):
        if self._xml is None:
            raise ValueError("registro corrupto")
        return self._xml


class _FakeChunk:
    def __init__(self, records, magic=True):
        self._records, self._magic = records, magic

    def verify(self):
        return self._magic

    def records(self):
        for r in self._records:
            if r == "boom":
                raise IndexError("bloque corrupto")
            yield r


def test_evtx_goes_through_python_evtx(monkeypatch, tmp_path):
    chunks = [
        _FakeChunk([_FakeRecord(_xml()), _FakeRecord(None), _FakeRecord(_xml(4624, 1002))]),
        _FakeChunk([], magic=False),
        _FakeChunk([_FakeRecord(_xml(4625, 1005)), "boom"]),
    ]

    class FakeHeader:
        def __init__(self, buf, offset):
            assert buf[:8] == windows_security.EVTX_MAGIC and offset == 0

        def check_magic(self):
            return True

        def major_version(self):
            return 3

        def header_chunk_size(self):
            return 0x1000

        def checksum(self):
            return self.calculate_checksum()

        def calculate_checksum(self):
            return 0

        def chunks(self):
            return chunks

    monkeypatch.setattr(windows_security, "FileHeader", FakeHeader)
    path = tmp_path / "Security.evtx"
    path.write_bytes(windows_security.EVTX_MAGIC + b"\x00" * 120)
    parser = WindowsSecurityParser(Options(CASE_ID, "ART-1"))
    with path.open("rb") as f:
        events = list(parser.parse(f))
    assert [e.source_ref for e in events] == ["record:1001", "record:1002", "record:1005"]
    assert parser.stats.formats == {"evtx"} and parser.stats.unrecognized == 3


@pytest.mark.parametrize(
    ("major", "minor", "crc_delta", "unrecognized"),
    [
        (3, 1, 0, 0),
        (3, 2, 0, 0),  # Windows 10/11; FileHeader.verify() de python-evtx lo rechaza
        (2, 1, 0, 1),
        (3, 2, 1, 1),  # checksum roto
    ],
)
def test_empty_evtx_header_checks(tmp_path, major, minor, crc_delta, unrecognized):
    # Cabecera EVTX sintética de 4096 bytes, sin bloques; el CRC32 cubre los primeros 0x78.
    header = bytearray(4096)
    struct.pack_into(
        "<8sQQQIHHHH", header, 0, windows_security.EVTX_MAGIC, 0, 0, 1, 128, minor, major, 4096, 0
    )
    struct.pack_into("<I", header, 0x7C, (zlib.crc32(header[:0x78]) + crc_delta) & 0xFFFFFFFF)
    path = tmp_path / "vacio.evtx"
    path.write_bytes(header)

    parser = WindowsSecurityParser(Options(CASE_ID, "ART-1"))
    with path.open("rb") as stream:
        assert list(parser.parse(stream)) == []
    assert parser.stats.formats == {"evtx"}
    assert parser.stats.records == parser.stats.unrecognized == unrecognized


def test_corrupt_evtx_header_with_real_library(tmp_path):
    path = tmp_path / "roto.evtx"
    path.write_bytes(windows_security.EVTX_MAGIC + b"\xff" * 64)
    parser = WindowsSecurityParser(Options(CASE_ID, "ART-1"))
    with path.open("rb") as f:
        assert list(parser.parse(f)) == []
    assert parser.stats.unrecognized == 1


# --- Con PostgreSQL ---


def test_ingest_windows_xml(conn, tmp_path):
    store = ArtifactStore(tmp_path / "store")
    src = tmp_path / "security.xml"
    src.write_text("<Events>" + _xml() + _xml(4624, 1002, user="alice") + "</Events>", "utf-8")
    art = add_artifact(conn, store, CASE_ID, src)

    content = ingest(conn, store, CASE_ID, art.id, "windows_security")
    assert content["count"] == 2 and content["records"] == 2 and content["parser"] == PARSER
    assert content["formats"] == ["xml"] and content["limitations"] == []
    rows = conn.execute(sa.select(event.c.source_ref).where(event.c.artifact_id == art.id))
    assert sorted(r.source_ref for r in rows) == ["record:1001", "record:1002"]
    entries = ledger.entries(conn, CASE_ID)
    assert entries[-1].entry_type == "events_ingested" and ledger.verify_chain(entries) == []
    with pytest.raises(ValueError, match="ya se ingirió"):
        ingest(conn, store, CASE_ID, art.id, "windows_security")
