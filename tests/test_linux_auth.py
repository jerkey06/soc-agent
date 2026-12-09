"""Parser linux_auth con datos sintéticos (IPs de documentación RFC 5737 / RFC 3849)."""

import json
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from zoneinfo import ZoneInfo

import pytest
import sqlalchemy as sa

from vigil_investigate.app.cases import add_artifact
from vigil_investigate.core.ingest import ingest
from vigil_investigate.domain.events import AuthActivity, OcsfStatus, TzSource
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import event
from vigil_investigate.tools.logs.linux_auth import PARSER, LinuxAuthParser, Options

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)

AUTH_LOG = """\
Dec 30 23:59:58 srv sshd[811]: Invalid user admin from 203.0.113.7 port 52144
Dec 30 23:59:58 srv sshd[811]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7
Dec 30 23:59:59 srv sshd[811]: Failed password for invalid user admin from 203.0.113.7 port 52144 ssh2
Dec 31 00:00:01 srv sshd[812]: message repeated 3 times: [ Failed password for root from 203.0.113.7 port 52150 ssh2]
Jan  1 00:00:02 srv sshd[813]: Accepted publickey for alice from 2001:db8::5 port 40022 ssh2: ED25519 SHA256:abc
Jan  1 00:00:02 srv sshd[813]: pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)
Jan  1 00:05:00 srv sshd[813]: pam_unix(sshd:session): session closed for user alice
Jan  1 00:06:00 srv sshd[814]: Failed password for bob from bastion.example.net port 2222 ssh2
Jan  1 00:07:00 srv CRON[900]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
Jan  1 00:08:00 srv kernel: random line the parser does not know

esto no es syslog
"""


def _parse(text, **opts):
    parser = LinuxAuthParser(Options(CASE_ID, "ART-1", **opts))
    return list(parser.parse(text.encode().splitlines(keepends=True))), parser.stats


def test_auth_log_patterns_and_status():
    events, stats = _parse(AUTH_LOG, year=2026)
    kinds = [(e.source_ref, e.attributes["event"], e.status_id) for e in events]
    assert kinds == [
        ("line:1", "invalid_user", OcsfStatus.OTHER),
        ("line:2", "pam_failure", OcsfStatus.OTHER),
        ("line:3", "failed", OcsfStatus.FAILURE),
        ("line:4", "failed", OcsfStatus.FAILURE),
        ("line:4#2", "failed", OcsfStatus.FAILURE),
        ("line:4#3", "failed", OcsfStatus.FAILURE),
        ("line:5", "accepted", OcsfStatus.SUCCESS),
        ("line:6", "session_opened", OcsfStatus.OTHER),
        ("line:7", "session_closed", OcsfStatus.OTHER),
        ("line:8", "failed", OcsfStatus.FAILURE),
        ("line:9", "session_opened", OcsfStatus.OTHER),
    ]
    assert stats.records == 11 and stats.events == 11 and stats.unrecognized == 2
    assert all(e.parser == PARSER and e.tz_source is TzSource.ASSUMED for e in events)

    invalid = events[2]
    assert invalid.user == "admin" and invalid.attributes["invalid_user"] is True
    assert invalid.src_ip == IPv4Address("203.0.113.7")
    assert invalid.attributes | {} == {
        "event": "failed", "method": "password", "port": 52144, "invalid_user": True, "pid": 811,
    }  # fmt: skip
    assert events[1].user is None and events[1].src_ip == IPv4Address("203.0.113.7")
    assert events[3].attributes["repeated"] == 3 and events[3].user == "root"
    assert events[6].src_ip == IPv6Address("2001:db8::5")
    assert events[6].attributes["method"] == "publickey"
    assert events[7].user == "alice"  # sin "(uid=1000)"
    assert events[8].activity_id == AuthActivity.LOGOFF
    assert events[9].src_ip is None and events[9].attributes["rhost"] == "bastion.example.net"
    assert events[10].process == "CRON" and events[10].attributes["service"] == "cron"
    assert events[2].raw == AUTH_LOG.splitlines()[2]


def test_year_rolls_over_and_assumed_year_is_reported():
    events, stats = _parse(AUTH_LOG, year=2026)
    assert events[0].time_utc == datetime(2026, 12, 30, 23, 59, 58, tzinfo=UTC)
    assert events[6].time_utc == datetime(2027, 1, 1, 0, 0, 2, tzinfo=UTC)
    assert events[0].time_original == "Dec 30 23:59:58"
    assert stats.assumed_year is None

    _, stats = _parse(AUTH_LOG)
    assert stats.assumed_year == datetime.now(UTC).year
    limits = stats.limitations("ART-1")
    assert any("no trae el año" in x for x in limits)
    assert any("2 de 11 líneas" in x for x in limits)
    assert any("zona horaria de 11 evento(s)" in x for x in limits)


def test_configured_timezone():
    line = "Jul  1 10:00:00 srv sshd[1]: Failed password for root from 198.51.100.2 port 1 ssh2\n"
    (e,), stats = _parse(line, year=2026, tz=ZoneInfo("America/Mexico_City"))
    assert e.tz_source is TzSource.CONFIGURED
    assert e.time_utc == datetime(2026, 7, 1, 16, 0, tzinfo=UTC)
    assert stats.limitations("ART-1") == []


def test_iso_syslog_has_explicit_timezone():
    line = "2026-12-08T12:00:01.250+01:00 srv sshd[1]: Accepted password for alice from 198.51.100.2 port 9 ssh2"
    (e,), stats = _parse(line)
    assert e.tz_source is TzSource.EXPLICIT
    assert e.time_utc == datetime(2026, 12, 8, 11, 0, 1, 250000, tzinfo=UTC)
    assert stats.formats == {"syslog_iso"} and stats.limitations("ART-1") == []


def test_journal_json():
    rows = [
        {
            "__REALTIME_TIMESTAMP": "1796731201000000",
            "_HOSTNAME": "srv",
            "SYSLOG_IDENTIFIER": "sshd",
            "_PID": "77",
            "MESSAGE": "Failed password for root from 192.0.2.9 port 60000 ssh2",
        },
        {  # journald exporta como lista de bytes los mensajes no UTF-8
            "__REALTIME_TIMESTAMP": "1796731202000000",
            "_HOSTNAME": "srv",
            "SYSLOG_IDENTIFIER": "sshd",
            "MESSAGE": list(b"Invalid user \xff\x00x from 192.0.2.9 port 60001"),
        },
        {"MESSAGE": "sin hora"},
    ]
    text = "\n".join(json.dumps(r) for r in rows) + "\n{roto\n"
    events, stats = _parse(text)
    assert [e.attributes["event"] for e in events] == ["failed", "invalid_user"]
    assert events[0].time_utc == datetime.fromtimestamp(1796731201, UTC)
    assert events[0].tz_source is TzSource.EXPLICIT and events[0].attributes["pid"] == 77
    assert "\x00" not in events[1].user and "�" in events[1].user
    assert stats.unrecognized == 2 and stats.formats == {"journal_json"}
    assert stats.limitations("ART-1")[0].startswith("2 de 4 líneas")


def test_hostile_lines_do_not_break_the_parser():
    lines = [
        b"Feb 30 10:00:00 srv sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n",
        b"Dec  8 10:00:00 srv sshd[1]: message repeated 999999999 times: [ Failed password for root from 192.0.2.1 port 1 ssh2]\n",
        b"Dec  8 10:00:01 srv sshd[1]: Failed password for root from 999.1.1.1 port 1 ssh2\n",
        b"\xff\xfe\x00garbage\r\n",
    ]
    parser = LinuxAuthParser(Options(CASE_ID, "ART-1", year=2026))
    events = list(parser.parse(lines))
    assert len(events) == 10_001  # tope de repeticiones + la IP inválida
    assert events[-1].src_ip is None and events[-1].attributes["rhost"] == "999.1.1.1"
    assert parser.stats.unrecognized == 2  # 30 de febrero y la basura


# --- Con PostgreSQL ---


def test_ingest_stores_events_and_writes_ledger(conn, tmp_path):
    store = ArtifactStore(tmp_path / "store")
    src = tmp_path / "auth.log"
    src.write_text(AUTH_LOG, encoding="utf-8")
    art = add_artifact(conn, store, CASE_ID, src)

    content = ingest(conn, store, CASE_ID, art.id, "linux_auth", year=2026)
    assert content["count"] == 11 and content["unrecognized"] == 2
    assert content["formats"] == ["syslog_bsd"] and content["parser"] == PARSER
    rows = conn.execute(sa.select(event).where(event.c.artifact_id == art.id)).all()
    assert len(rows) == 11

    entries = ledger.entries(conn, CASE_ID)
    assert entries[-1].entry_type == "events_ingested" and entries[-1].content == content
    assert ledger.verify_chain(entries) == []

    with pytest.raises(ValueError, match="ya se ingirió"):
        ingest(conn, store, CASE_ID, art.id, "linux_auth", year=2026)


def test_ingest_rejects_unknown_parser_and_foreign_artifact(conn, tmp_path):
    store = ArtifactStore(tmp_path / "store")
    with pytest.raises(ValueError, match="Parser desconocido"):
        ingest(conn, store, CASE_ID, "ART-x", "evtx")
    with pytest.raises(LookupError, match="no pertenece"):
        ingest(conn, store, CASE_ID, "ART-x", "linux_auth")
