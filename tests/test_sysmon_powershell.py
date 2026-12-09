"""Parsers sysmon y powershell (4104) con eventos sintéticos (IPs de documentación RFC 5737)."""

import io
import json
from ipaddress import IPv4Address

import pytest
import sqlalchemy as sa

from vigil_investigate.app.cases import add_artifact
from vigil_investigate.core.ingest import ingest
from vigil_investigate.domain.events import OcsfClass, OcsfStatus
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import event
from vigil_investigate.tools.logs import powershell, sysmon
from vigil_investigate.tools.logs.windows_security import Options

CASE_ID = "INC-TEST-1"
NS = "http://schemas.microsoft.com/win/2004/08/events/event"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _xml(provider, event_id, record_id, data, time="2026-12-08T12:00:01.1234567Z", sid=None):
    fields = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    security = f'<Security UserID="{sid}"/>' if sid else ""
    return (
        f'<Event xmlns="{NS}"><System><Provider Name="{provider}"/>'
        f"<EventID>{event_id}</EventID><EventRecordID>{record_id}</EventRecordID>"
        f'<TimeCreated SystemTime="{time}"/><Computer>ws01.corp.example</Computer>{security}'
        f"</System><EventData>{fields}</EventData></Event>"
    )


def _sysmon(event_id, record_id, **data):
    return _xml(sysmon.PROVIDER, event_id, record_id, data)


def _block(record_id, number, total, text, block="b-1", time="2026-12-08T12:00:01Z"):
    data = {"MessageNumber": number, "MessageTotal": total, "ScriptBlockText": text,
            "ScriptBlockId": block, "Path": "C:\\tmp\\x.ps1"}  # fmt: skip
    return _xml(powershell.PROVIDER, 4104, record_id, data, time=time, sid="S-1-5-21-1-1001")


def _parse(cls, data):
    parser = cls(Options(CASE_ID, "ART-1"))
    return list(parser.parse(io.BytesIO(data))), parser.stats


def test_sysmon_process_network_and_dns():
    doc = "<Events>" + "".join([
        _sysmon(1, 10, Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                CommandLine="powershell -enc SQBFAFgA", ParentImage="C:\\Windows\\explorer.exe",
                ProcessId="4242", ParentProcessId="1000", User="CORP\\ana",
                Hashes=f"MD5=D41D8CD98F00B204E9800998ECF8427E,SHA256={SHA256.upper()},IMPHASH=-"),
        _sysmon(3, 11, Image="C:\\x.exe", Protocol="tcp", Initiated="true", SourceIp="10.0.0.5",
                SourcePort="50000", DestinationIp="203.0.113.7", DestinationPort="443",
                DestinationHostname="-"),
        _sysmon(22, 12, Image="C:\\x.exe", QueryName="bad.example", QueryStatus="9003",
                QueryResults="-"),
        _sysmon(5, 13, Image="C:\\x.exe"),  # fin de proceso: fuera de alcance
        _xml("Otro", 1, 14, {"Image": "x"}),
    ]) + "</Events>"  # fmt: skip
    events, stats = _parse(sysmon.SysmonParser, doc.encode())
    assert stats.records == 5 and stats.skipped == 2 and stats.unrecognized == 0
    assert stats.limitations("ART-1") == [
        "2 registros de ART-1 no son 1, 3 o 22 de Microsoft-Windows-Sysmon y no se analizaron"
    ]
    proc, net, dns = events
    assert (proc.class_uid, proc.activity_id, proc.status_id) == (OcsfClass.PROCESS_ACTIVITY, 1, 1)
    assert proc.process.endswith("powershell.exe") and proc.user == "CORP\\ana"
    assert proc.parser == "sysmon@1" and proc.source_ref == "record:10"
    assert proc.attributes == {
        "event_id": 1, "record_id": 10, "pid": 4242, "parent_pid": 1000,
        "command_line": "powershell -enc SQBFAFgA", "parent_image": "C:\\Windows\\explorer.exe",
        "md5": "d41d8cd98f00b204e9800998ecf8427e", "sha256": SHA256,
    }  # fmt: skip
    assert net.class_uid == OcsfClass.NETWORK_ACTIVITY
    assert (net.src_ip, net.dst_ip) == (IPv4Address("10.0.0.5"), IPv4Address("203.0.113.7"))
    assert net.attributes["dst_port"] == 443 and net.attributes["initiated"] is True
    assert "dst_hostname" not in net.attributes
    assert dns.class_uid == OcsfClass.DNS_ACTIVITY and dns.status_id == OcsfStatus.FAILURE
    assert dns.attributes["query_name"] == "bad.example" and dns.src_ip is None


def test_hashes_ignores_junk():
    assert sysmon.hashes("SHA1=ABC,bogus,MD5=,SHA256=12=34") == {"sha1": "abc"}
    assert sysmon.hashes(None) == {}


def test_powershell_reassembles_blocks_in_any_order():
    doc = "".join([
        _block(3, 3, 3, "-Name x"),
        _block(1, 1, 3, "Get-", time="2026-12-08T12:00:00Z"),
        _block(9, 1, 1, "whoami", block="b-2"),
        _block(2, 2, 3, "Process "),
        _xml(powershell.PROVIDER, 4103, 4, {"Payload": "x"}),  # otro EventID
    ])  # fmt: skip
    events, stats = _parse(powershell.PowerShellParser, doc.encode())
    assert stats.records == 5 and stats.events == 2 and stats.skipped == 1
    one, joined = events  # se emite al completarse
    assert one.attributes["script_block_text"] == "whoami" and one.source_ref == "record:9"
    assert joined.attributes["script_block_text"] == "Get-Process -Name x"
    assert joined.source_ref == "record:1" and joined.time_original == "2026-12-08T12:00:00Z"
    assert joined.class_uid == OcsfClass.SCRIPT_ACTIVITY and joined.activity_id == 1
    assert joined.attributes["complete"] is True and joined.attributes["parts"] == 3
    assert joined.attributes["user_sid"] == "S-1-5-21-1-1001"
    assert joined.attributes["path"] == "C:\\tmp\\x.ps1" and joined.parser == "powershell@1"
    assert joined.raw.count("ScriptBlockText") == 3


def test_powershell_incomplete_block_is_emitted_and_declared():
    events, stats = _parse(powershell.PowerShellParser, (_block(1, 1, 2, "Invoke-")).encode())
    (only,) = events
    assert only.attributes["complete"] is False and only.attributes["parts_total"] == 2
    assert stats.limitations("ART-1") == [
        "1 bloques de script de ART-1 están incompletos (faltan partes 4104) y se analizaron "
        + "con lo disponible"
    ]
    bad = _block(5, 4, 2, "x")  # MessageNumber > MessageTotal
    assert _parse(powershell.PowerShellParser, bad.encode())[1].unrecognized == 1


def test_powershell_from_evtx_dump_jsonl():
    record = {"Event": {"System": {
        "Provider": {"#attributes": {"Name": powershell.PROVIDER}}, "EventID": 4104,
        "EventRecordID": 7, "TimeCreated": {"#attributes": {"SystemTime": "2026-12-08T12:00:00Z"}},
        "Computer": "ws01", "Security": {"#attributes": {"UserID": "S-1-5-18"}}},
        "EventData": {"MessageNumber": 1, "MessageTotal": 1, "ScriptBlockText": "ls",
                      "ScriptBlockId": "b-9", "Path": None}}}  # fmt: skip
    (e,), _ = _parse(powershell.PowerShellParser, json.dumps(record).encode())
    assert e.attributes["user_sid"] == "S-1-5-18" and "path" not in e.attributes


# --- Con PostgreSQL ---


@pytest.mark.parametrize(
    ("parser", "doc", "count"),
    [
        ("sysmon", _sysmon(1, 10, Image="C:\\x.exe", Hashes=f"SHA256={SHA256}"), 1),
        ("powershell", _block(1, 1, 2, "a") + _block(2, 2, 2, "b"), 1),
    ],
)
def test_ingest(conn, tmp_path, parser, doc, count):
    store = ArtifactStore(tmp_path / "store")
    src = tmp_path / "log.xml"
    src.write_text(doc, "utf-8")
    art = add_artifact(conn, store, CASE_ID, src)
    content = ingest(conn, store, CASE_ID, art.id, parser)
    assert content["count"] == count and content["parser"] == f"{parser}@1"
    rows = conn.execute(sa.select(event.c.attributes).where(event.c.artifact_id == art.id)).all()
    assert len(rows) == count
