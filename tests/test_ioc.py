"""Extractor de IOC con datos sintéticos (IP de documentación, dominios .example)."""

import io
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import pytest
import sqlalchemy as sa

from vigil_investigate.app.cases import add_artifact, run_tool
from vigil_investigate.core.ingest import ingest
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import evidence
from vigil_investigate.tools import ioc
from vigil_investigate.tools.ioc import IocIn, extract, find_iocs, ioc_id, refang
from vigil_investigate.tools.logs.query import Cursor, LogMatch, QueryPage

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
MD5 = "D41D8CD98F00B204E9800998ECF8427E"


def test_finds_each_kind_normalized():
    text = (
        f"GET https://Evil.Example/path?q=1). from 203.0.113.7 and 2001:DB8::5 "
        f"mail Ana@Corp.Example hash {SHA256} md5 {MD5} sha1 {'a' * 40} host c2.bad.example."
    )
    assert list(find_iocs(text)) == [
        ("url", "https://evil.example/path?q=1"),
        ("domain", "evil.example"),
        ("ip", "203.0.113.7"),
        ("ip", "2001:db8::5"),
        ("email", "ana@corp.example"),
        ("hash", SHA256),
        ("hash", MD5.lower()),
        ("hash", "a" * 40),
        ("domain", "c2.bad.example"),
    ]


def test_defanged_values_are_refanged():
    assert refang("hxxps://bad[.]example/x ana[@]corp[.]example") == (
        "https://bad.example/x ana@corp.example"
    )
    assert list(find_iocs("hxxp://198.51.100[.]9/a")) == [
        ("url", "http://198.51.100.9/a"),
        ("ip", "198.51.100.9"),
    ]


def test_url_credentials_are_dropped():
    url = "http://" + "ana" + ":" + "x" + "@files.example:8080/a"
    assert next(find_iocs(url)) == ("url", "http://files.example:8080/a")


@pytest.mark.parametrize(
    "text",
    [
        r"C:\Windows\System32\svchost.exe started",
        "unit sshd.service and auth.log",
        "time 12:00:01 mac aa:bb:cc:dd:ee:ff",
        "version 1.2.3 and 999.1.1.1 and 1.2.3.4.5",
        "logon id 0x3e7, SHA256:Zm9vYmFy",
        "deadbeef" * 3,  # 24 hex: no es un hash conocido
        "/var/log/secure.example",  # parte de una ruta
        "0.0.0.0 and ::",
    ],
)
def test_not_iocs(text):
    assert list(find_iocs(text)) == []


class _Ctx:
    case_id = CASE_ID

    def __init__(self, data=b"", pages=()):
        self.data, self.pages, self.calls = data, list(pages), []

    def open_artifact(self, artifact_id):
        return io.BytesIO(self.data)

    def query_logs(self, args):
        self.calls.append(args)
        return self.pages.pop(0)


def test_extract_from_text_artifact_counts_and_refs():
    data = (
        b"Dec  8 12:00:01 srv sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n"
        b"Dec  8 12:00:02 srv sshd[1]: Failed password for root from 203.0.113.7 port 2 ssh2\n"
        b"Dec  8 12:00:03 srv sshd[1]: Accepted password for ana from 10.0.0.5 port 3 ssh2\n"
        b"curl hxxp://payload[.]example/x.sh\n"
    )
    out = extract(IocIn(artifact_id="ART-1"), _Ctx(data))
    assert out.status == "ok" and out.limitations == []
    by_value = {i.value: i for i in out.data.iocs}
    attacker = by_value["203.0.113.7"]
    assert attacker.count == 2 and attacker.refs == ["ART-1:line:1", "ART-1:line:2"]
    assert attacker.id == ioc_id("ip", "203.0.113.7")
    assert attacker.non_public  # 203.0.113.0/24 es de documentación (RFC 5737)
    assert by_value["10.0.0.5"].non_public is True
    assert by_value["http://payload.example/x.sh"].kind == "url"
    assert by_value["payload.example"].refs == ["ART-1:line:4"]
    assert out.summary["total"] == 4
    assert out.summary["by_kind"] == {"ip": 2, "url": 1, "domain": 1}
    assert out.summary["top"][0]["value"] == "payload.example"  # lo consultable primero


def test_extract_skips_binary_artifacts():
    out = extract(IocIn(artifact_id="ART-1"), _Ctx(b"ElfFile\x00" + b"\x00" * 64))
    assert out.status == "no_results" and "windows_evtx" in out.limitations[0]


def test_extract_caps(monkeypatch):
    monkeypatch.setattr(ioc, "MAX_IOCS", 2)
    monkeypatch.setattr(ioc, "MAX_LINE", 40)
    data = b"198.51.100.1 198.51.100.2 198.51.100.3\n" + b"x" * 30 + b" 198.51.100.4 198.51.100.5\n"
    out = extract(IocIn(artifact_id="ART-1"), _Ctx(data))
    assert out.status == "partial" and out.data.truncated
    assert [i.value for i in out.data.iocs] == ["198.51.100.1", "198.51.100.2"]
    assert any("línea 2" in x for x in out.limitations)
    assert any("máximo de 2 IOC" in x for x in out.limitations)


def _match(n, **over):
    now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    values = {
        "id": n,
        "artifact_id": "ART-1",
        "source_ref": f"record:{n}",
        "parser": "windows_security@1",
        "time_utc": now + timedelta(seconds=n),
        "time_original": "x",
        "tz_source": "explicit",
        "class_uid": 3002,
        "activity_id": 1,
        "status_id": 2,
        "user": "admin",
        "host": "dc01.corp.example",
        "src_ip": "203.0.113.7",
        "dst_ip": None,
    }
    return LogMatch.model_validate(values | over)


def test_extract_from_events_pages_through_the_case():
    cursor = Cursor(time_utc=datetime(2026, 12, 8, tzinfo=UTC), id=1)
    pages = [
        QueryPage(events=[_match(1), _match(2, host="WS01")], next_cursor=cursor),
        QueryPage(events=[_match(3, src_ip="::", dst_ip="192.0.2.10")], next_cursor=None),
    ]
    ctx = _Ctx(pages=pages)
    out = extract(IocIn(), ctx)
    assert [c.cursor for c in ctx.calls] == [None, cursor]
    values = {i.value: i for i in out.data.iocs}
    assert set(values) == {"203.0.113.7", "192.0.2.10", "dc01.corp.example"}
    assert values["203.0.113.7"].refs == ["ART-1:record:1", "ART-1:record:2"]
    assert values["dc01.corp.example"].count == 2 and out.data.source == "events"


# --- Con PostgreSQL ---


def test_ioc_extract_runs_as_tool_over_ingested_events(conn, tmp_path):
    store = ArtifactStore(tmp_path / "store")
    src = tmp_path / "auth.log"
    src.write_text(
        "Dec  8 12:00:01 srv sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n"
        "Dec  8 12:00:02 srv sshd[1]: Failed password for root from 203.0.113.7 port 2 ssh2\n",
        "utf-8",
    )
    art = add_artifact(conn, store, CASE_ID, src)
    ingest(conn, store, CASE_ID, art.id, "linux_auth", year=2026)

    from_events = run_tool(conn, store, CASE_ID, "ioc.extract", {})
    assert from_events.status == "ok"
    assert from_events.summary["top"][0] == {
        "id": ioc_id("ip", "203.0.113.7"), "kind": "ip", "value": "203.0.113.7", "count": 2,
        "non_public": True,
    }  # fmt: skip
    stored = conn.execute(
        sa.select(evidence.c.content).where(evidence.c.id == from_events.evidence_ids[0])
    ).scalar_one()
    assert stored["iocs"][0]["refs"] == [f"{art.id}:line:1", f"{art.id}:line:2"]

    from_text = run_tool(conn, store, CASE_ID, "ioc.extract", {"artifact_id": art.id})
    assert from_text.status == "ok" and from_text.summary["total"] == 1
    assert ip_address(from_text.summary["top"][0]["value"]).is_private  # documentación
