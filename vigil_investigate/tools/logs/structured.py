"""Normalización de registros web, de aplicaciones y exportados de Wazuh."""

from collections.abc import Iterator
from datetime import datetime, tzinfo
from ipaddress import ip_address
from typing import BinaryIO

from vigil_investigate.domain.events import (
    AuthActivity,
    Event,
    OcsfClass,
    OcsfStatus,
    TzSource,
    normalize_time,
)
from vigil_investigate.tools.logs import records, web_access

APP_JSON = "app_json"
APP_CSV = "app_csv"
WAZUH = "wazuh"
_PARSERS = {
    web_access.NAME: web_access.records,
    APP_JSON: records.json_records,
    APP_CSV: records.csv_records,
    WAZUH: records.json_records,
}
_STATUS = {
    "ok": OcsfStatus.SUCCESS,
    "success": OcsfStatus.SUCCESS,
    "failure": OcsfStatus.FAILURE,
    "failed": OcsfStatus.FAILURE,
    "error": OcsfStatus.FAILURE,
}
_AUTH = {
    "authentication_success": OcsfStatus.SUCCESS,
    "authentication_failed": OcsfStatus.FAILURE,
}


def _safe(text: str) -> str:
    return text.replace("\x00", "\ufffd").encode("utf-8", "replace").decode("utf-8")


def _text(value: object) -> str | None:
    return _safe(value) if isinstance(value, str) and value.strip() not in ("", "-") else None


def _first(data: dict, *keys: str) -> str | None:
    return next((value for key in keys if (value := _text(data.get(key))) is not None), None)


def _obj(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _ip(value: object):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return ip_address(value.strip())
    except ValueError:
        return None


def _attributes(data: dict) -> dict:
    return {
        key: _safe(value) if isinstance(value, str) else value
        for key, value in data.items()
        if type(value) in (str, int, bool)
    }


def _iso(data: dict) -> tuple[datetime, str]:
    original = _first(data, "timestamp", "@timestamp", "time")
    stamp = original.strip() if original is not None else ""
    if len(stamp) < 16 or stamp[10] not in "Tt ":
        raise ValueError("Sin fecha y hora ISO 8601")
    return datetime.fromisoformat(stamp), original


def _application(data: dict) -> tuple[datetime, str, dict]:
    when, original = _iso(data)
    status = _first(data, "status")
    attrs = {key: data.get(key) for key in ("service", "level", "message", "event_type", "status")}
    return (
        when,
        original,
        {
            "class_uid": OcsfClass.BASE_EVENT,
            "status_id": _STATUS.get((status or "").strip().lower(), OcsfStatus.UNKNOWN),
            "host": _first(data, "host", "hostname"),
            "user": _first(data, "user", "username"),
            "src_ip": _first(data, "src_ip", "source_ip"),
            "dst_ip": _first(data, "dst_ip", "destination_ip"),
            "process": _first(data, "process", "process_name"),
            "attributes": attrs,
        },
    )


def _wazuh(data: dict) -> tuple[datetime, str, dict]:
    if "_source" in data:
        data = _obj(data["_source"])
    when, original = _iso(data)
    rule, agent = _obj(data.get("rule")), _obj(data.get("agent"))
    details, decoder = _obj(data.get("data")), _obj(data.get("decoder"))
    if not (rule or agent or decoder):
        raise ValueError("Sin metadatos de Wazuh")
    groups = rule.get("groups")
    declared = (
        {_AUTH[g] for g in groups if isinstance(g, str) and g in _AUTH}
        if isinstance(groups, list)
        else set()
    )
    status = next(iter(declared)) if len(declared) == 1 else OcsfStatus.UNKNOWN
    return (
        when,
        original,
        {
            "class_uid": OcsfClass.AUTHENTICATION if declared else OcsfClass.BASE_EVENT,
            "activity_id": AuthActivity.LOGON if declared else None,
            "status_id": status,
            "host": _first(agent, "name") or _first(details, "hostname"),
            "user": _first(details, "dstuser", "srcuser", "user"),
            "src_ip": _first(details, "srcip", "src_ip"),
            "dst_ip": _first(details, "dstip", "dst_ip", "dest_ip"),
            "process": _first(details, "program_name"),
            "attributes": _attributes(
                {
                    "wazuh_id": data.get("id"),
                    "rule_id": rule.get("id"),
                    "rule_level": rule.get("level"),
                    "rule_description": rule.get("description"),
                    "agent_id": agent.get("id"),
                    "decoder": decoder.get("name"),
                    "location": data.get("location"),
                }
            ),
        },
    )


_FIELDS = {
    web_access.NAME: web_access.event_fields,
    APP_JSON: _application,
    APP_CSV: _application,
    WAZUH: _wazuh,
}


class LogParser:
    def __init__(self, case: str, artifact: str, name: str, tz: tzinfo | None = None) -> None:
        self.case = case
        self.artifact = artifact
        self.name = name
        self.tz = tz
        self.stats = records.Stats()

    def parse(self, stream: BinaryIO) -> Iterator[Event]:
        for record in _PARSERS[self.name](stream, self.stats):
            self.stats.records += 1
            if record.data is None:
                self.stats.unrecognized += 1
                continue
            try:
                when, original, fields = _FIELDS[self.name](record.data)
                timestamp, source = normalize_time(when, self.tz)
                fields["src_ip"] = _ip(fields.get("src_ip"))
                fields["dst_ip"] = _ip(fields.get("dst_ip"))
                fields["user"] = _text(fields.get("user"))
                fields["attributes"] = _attributes(fields["attributes"])
                item = Event(
                    investigation_id=self.case,
                    artifact_id=self.artifact,
                    source_ref=record.ref,
                    time_utc=timestamp,
                    time_original=original,
                    tz_source=source,
                    parser=f"{self.name}@1",
                    raw=_safe(record.raw),
                    **fields,
                )
            except (ValueError, OverflowError):
                self.stats.unrecognized += 1
                continue
            if source is TzSource.ASSUMED:
                self.stats.assumed_tz += 1
            yield item
