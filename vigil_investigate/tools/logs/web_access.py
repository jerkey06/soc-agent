"""Accesos HTTP en Common y Combined Log Format."""

import re
from collections.abc import Iterator
from datetime import datetime
from typing import BinaryIO

from vigil_investigate.domain.events import OcsfClass, OcsfStatus
from vigil_investigate.tools.logs.records import Record, Stats, lines

NAME = "web_access"
_QUOTED = r'(?:[^"\\]|\\.)*'
_LINE = re.compile(
    rf'^(?P<client>\S+) \S+ (?P<user>\S+) \[(?P<time>[^]]+)\] "(?P<request>{_QUOTED})" '
    rf'(?P<status>[0-9]{{3}}) (?P<size>[0-9]{{1,20}}|-)(?: "(?P<referrer>{_QUOTED})" '
    rf'"(?P<user_agent>{_QUOTED})")?[ \t]*$'
)
_TIME = re.compile(r"^([0-9]{2})/([A-Za-z]{3})/([0-9]{4}:[0-9:]{8} [+-][0-9]{4})$")
_MONTH_NUMBER = {
    month: i
    for i, month in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1
    )
}
_ACTIVITY = {
    name: code
    for code, name in enumerate(
        ("CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT", "TRACE", "PATCH"), 1
    )
}


def recognized(text: str) -> bool:
    return _LINE.fullmatch(text.rstrip("\r\n")) is not None


def records(stream: BinaryIO, stats: Stats) -> Iterator[Record]:
    for number, chunk in lines(stream):
        ref = f"line:{number}"
        if chunk is None:
            stats.notes.add("Hay líneas mayores de 256 KiB")
            yield Record(ref)
            continue
        raw = chunk.rstrip("\r\n")
        if not raw.strip():
            continue
        match = _LINE.fullmatch(raw)
        if match is None:
            yield Record(ref, raw)
            continue
        stats.formats.add("combined" if match["referrer"] is not None else "common")
        yield Record(ref, raw, match.groupdict())


def parse_time(original: str) -> datetime:
    match = _TIME.fullmatch(original)
    if match is None or (month := _MONTH_NUMBER.get(match[2].lower())) is None:
        raise ValueError("Marca de tiempo web inválida")
    return datetime.strptime(f"{match[1]}/{month:02}/{match[3]}", "%d/%m/%Y:%H:%M:%S %z")


def event_fields(data: dict) -> tuple[datetime, str, dict]:
    raw_time = data["time"]
    when = parse_time(raw_time)
    status = int(data["status"])
    if status == 0:
        outcome = OcsfStatus.UNKNOWN
    elif 200 <= status < 300:
        outcome = OcsfStatus.SUCCESS
    elif 400 <= status < 600:
        outcome = OcsfStatus.FAILURE
    else:
        outcome = OcsfStatus.OTHER

    attributes = {"client": data["client"], "http_status": status}
    if data["size"] != "-":
        attributes["bytes_sent"] = int(data["size"])
    activity = None
    request = data["request"].split(maxsplit=2)
    if len(request) >= 2:
        method, target = request[:2]
        activity = _ACTIVITY.get(method, 99)
        attributes.update(method=method, request_target=target)
        if len(request) == 3:
            attributes["http_version"] = request[2]
    for key in ("referrer", "user_agent"):
        if data[key] not in (None, "-"):
            attributes[key] = data[key]
    return (
        when,
        raw_time,
        {
            "class_uid": OcsfClass.HTTP_ACTIVITY,
            "activity_id": activity,
            "status_id": outcome,
            "src_ip": data["client"],
            "user": data["user"],
            "attributes": attributes,
        },
    )
