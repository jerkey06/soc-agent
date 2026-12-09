"""Parser de autenticación Linux: auth.log / secure (syslog) y journalctl -o json.

Formatos de línea:
- syslog clásico: "Dec  8 12:00:01 srv sshd[811]: …", sin año ni zona horaria;
- syslog con fecha ISO 8601 (rsyslog moderno): "2026-12-08T12:00:01.123+01:00 srv sshd[811]: …";
- journal JSON: un objeto por línea con __REALTIME_TIMESTAMP (UTC) y MESSAGE.

Los patrones están versionados: cambiar uno exige subir VERSION, y los eventos guardan
parser="linux_auth@<versión>". Solo "failed" y "accepted" llevan el resultado del intento
(FAILURE / SUCCESS); el resto es contexto (OTHER) para no contar dos veces el mismo intento,
porque sshd y PAM escriben varias líneas por cada uno.
"""

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, tzinfo
from ipaddress import ip_address
from typing import Any

from vigil_investigate.domain.events import (
    AuthActivity,
    Event,
    OcsfClass,
    OcsfStatus,
    TzSource,
    normalize_time,
    tz_limitation,
)

NAME = "linux_auth"
VERSION = 1
PARSER = f"{NAME}@{VERSION}"
MAX_REPEAT = 10_000  # "message repeated N times": tope por si la línea viene manipulada


def parse_bsd_time(original: str, year: int) -> datetime:
    month, day, time = original.split()
    if month not in _MONTHS:
        raise ValueError("Mes syslog inválido")
    return datetime.strptime(f"{year} {_MONTHS[month]} {day} {time}", "%Y %m %d %H:%M:%S")


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern[str]
    activity: AuthActivity
    status: OcsfStatus


def _p(name: str, regex: str, activity: AuthActivity, status: OcsfStatus) -> Pattern:
    return Pattern(name, re.compile(regex), activity, status)


L, O, F, S = AuthActivity.LOGON, OcsfStatus.OTHER, OcsfStatus.FAILURE, OcsfStatus.SUCCESS
_FROM = r"from (?P<rhost>\S+)(?: port (?P<port>\d+))?"
PATTERNS = [
    _p(
        "failed",
        rf"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) {_FROM}",
        L,
        F,
    ),
    _p("accepted", rf"^Accepted (?P<method>\S+) for (?P<user>\S+) {_FROM}", L, S),
    _p("invalid_user", rf"^Invalid user (?P<user>\S*) {_FROM}", L, O),
    _p(
        "max_attempts",
        rf"^(?:error: )?maximum authentication attempts exceeded for (?P<invalid>invalid user )?(?P<user>\S*) {_FROM}",
        L,
        O,
    ),
    _p(
        "pam_failure",
        r"^pam_unix\((?P<service>[\w-]+):auth\): authentication failure;(?P<kv>.*)$",
        L,
        O,
    ),
    _p(
        "session_opened",
        r"^pam_unix\((?P<service>[\w-]+):session\): session opened for user (?P<user>[^\s(]+)",
        L,
        O,
    ),
    _p(
        "session_closed",
        r"^pam_unix\((?P<service>[\w-]+):session\): session closed for user (?P<user>\S+)",
        AuthActivity.LOGOFF,
        O,
    ),
]

_BSD = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<rest>.*)$"
)
_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) (?P<host>\S+) (?P<rest>.*)$"
)
_TAG = re.compile(r"^(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*?) ?\]$")
_KV = re.compile(r"(\w+)=(\S*)")
_MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
    )
}
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


@dataclass(frozen=True)
class Options:
    investigation_id: str
    artifact_id: str
    year: int | None = None  # el syslog clásico no trae año
    tz: tzinfo | None = None  # zona de la fuente, si el analista la conoce


@dataclass
class Stats:
    records: int = 0  # líneas no vacías
    events: int = 0
    unrecognized: int = 0
    assumed_tz: int = 0
    assumed_year: int | None = None
    formats: set[str] = field(default_factory=set)

    def limitations(self, artifact_id: str) -> list[str]:
        out = []
        if self.unrecognized:
            out.append(
                f"{self.unrecognized} de {self.records} líneas de {artifact_id} no coinciden con "
                f"los patrones de {PARSER} y no se analizaron"
            )
        if self.assumed_year is not None:
            out.append(f"{artifact_id} no trae el año en las fechas; se supuso {self.assumed_year}")
        if self.assumed_tz:
            out.append(tz_limitation(artifact_id, self.assumed_tz))
        return out


@dataclass
class _Line:
    """Una línea ya separada en cabecera y mensaje."""

    number: int
    raw: str
    time: datetime
    time_original: str
    tz_source: TzSource
    host: str | None
    process: str | None
    pid: int | None
    message: str


class LinuxAuthParser:
    def __init__(self, options: Options) -> None:
        self.options = options
        self.stats = Stats()
        self._year = options.year or datetime.now(UTC).year
        self._last_month = 0

    def parse(self, stream: Iterable[bytes | str]) -> Iterator[Event]:
        for number, chunk in enumerate(stream, 1):
            text = chunk.decode("utf-8", "replace") if isinstance(chunk, bytes) else chunk
            # PostgreSQL no admite NUL en TEXT; el original intacto sigue en el almacén.
            text = text.rstrip("\r\n").replace("\x00", "\ufffd")
            if not text.strip():
                continue
            self.stats.records += 1
            line = self._split(number, text)
            events = list(self._events(line)) if line else []
            if not events:
                self.stats.unrecognized += 1
            for e in events:
                self.stats.events += 1
                if e.tz_source is TzSource.ASSUMED:
                    self.stats.assumed_tz += 1
                yield e

    # --- Cabeceras ---

    def _split(self, number: int, text: str) -> _Line | None:
        if text.lstrip().startswith("{"):
            return self._journal(number, text)
        if m := _ISO.match(text):
            try:
                value = datetime.fromisoformat(m["ts"])
            except ValueError:
                return None
            return self._syslog(number, text, m["ts"], value, m["host"], m["rest"], "syslog_iso")
        if m := _BSD.match(text):
            month = _MONTHS.get(m["mon"])
            if month is None:
                return None
            if self.options.year is None and self.stats.assumed_year is None:
                self.stats.assumed_year = self._year
            if self._last_month and month < self._last_month - 6:
                self._year += 1  # diciembre → enero dentro del mismo archivo
            self._last_month = month
            original = f"{m['mon']} {m['day']:>2} {m['time']}"
            try:
                value = parse_bsd_time(original, self._year)
            except ValueError:
                return None
            return self._syslog(number, text, original, value, m["host"], m["rest"], "syslog_bsd")
        return None

    def _syslog(self, number, text, original, value, host, rest, fmt) -> _Line | None:
        tag = _TAG.match(rest)
        if tag is None:
            return None
        self.stats.formats.add(fmt)
        time, tz_source = normalize_time(value, self.options.tz)
        return _Line(
            number, text, time, original, tz_source, host, tag["proc"],
            int(tag["pid"]) if tag["pid"] else None, tag["msg"],
        )  # fmt: skip

    def _journal(self, number: int, text: str) -> _Line | None:
        try:
            obj = json.loads(text)
            micros = int(obj["__REALTIME_TIMESTAMP"])
        except (ValueError, KeyError, TypeError):
            return None
        if not isinstance(obj, dict):
            return None
        message = obj.get("MESSAGE")
        if isinstance(message, list):  # journald exporta como bytes los mensajes no UTF-8
            try:
                message = bytes(message).decode("utf-8", "replace")
            except (ValueError, TypeError):
                return None
        if not isinstance(message, str):
            return None
        self.stats.formats.add("journal_json")
        pid = obj.get("_PID")
        return _Line(
            number=number,
            raw=text,
            time=_EPOCH + timedelta(microseconds=micros),
            time_original=str(obj["__REALTIME_TIMESTAMP"]),
            tz_source=TzSource.EXPLICIT,  # journald guarda la hora en UTC
            host=_text(obj.get("_HOSTNAME")),
            process=_text(obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM")),
            pid=int(pid) if isinstance(pid, str | int) and str(pid).isdigit() else None,
            message=message.replace("\x00", "\ufffd"),
        )

    # --- Mensajes ---

    def _events(self, line: _Line) -> Iterator[Event]:
        message, repeat = line.message, 1
        if m := _REPEATED.match(message):
            message, repeat = m["msg"], min(int(m["n"]), MAX_REPEAT)
        for pattern in PATTERNS:
            if m := pattern.regex.match(message):
                break
        else:
            return
        groups = {k: v for k, v in m.groupdict().items() if v is not None}
        if kv := groups.pop("kv", None):
            pairs = dict(_KV.findall(kv))
            groups |= {k: pairs[k] for k in ("user", "rhost") if pairs.get(k)}

        attributes: dict[str, Any] = {"event": pattern.name}
        for key in ("method", "service"):
            if key in groups:
                attributes[key] = groups[key]
        if "port" in groups:
            attributes["port"] = int(groups["port"])
        if "invalid" in groups:
            attributes["invalid_user"] = True
        if line.pid is not None:
            attributes["pid"] = line.pid
        src_ip = None
        if rhost := groups.get("rhost"):
            try:
                src_ip = ip_address(rhost)
            except ValueError:
                attributes["rhost"] = rhost[:255]  # nombre de host (UseDNS) u otra cosa
        if repeat > 1:
            attributes["repeated"] = repeat

        for i in range(1, repeat + 1):
            yield Event(
                investigation_id=self.options.investigation_id,
                artifact_id=self.options.artifact_id,
                source_ref=f"line:{line.number}" if i == 1 else f"line:{line.number}#{i}",
                time_utc=line.time,
                time_original=line.time_original,
                tz_source=line.tz_source,
                class_uid=OcsfClass.AUTHENTICATION,
                activity_id=pattern.activity,
                status_id=pattern.status,
                host=line.host,
                user=groups.get("user") or None,
                src_ip=src_ip,
                process=line.process,
                attributes=attributes,
                parser=PARSER,
                raw=line.raw,
            )


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None
