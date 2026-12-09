"""Parser del registro Security de Windows: eventos 4624 (inicio de sesión) y 4625 (fallo).

Formatos de entrada, detectados por contenido:
- EVTX binario, leído con python-evtx;
- XML: exportación del Visor de eventos (<Events><Event>…) o <Event> sueltos (Get-WinEvent
  | ForEach-Object ToXml);
- JSON Lines con la forma de evtx_dump -o jsonl ({"Event": {"System": …, "EventData": …}}).

SystemTime está en UTC, así que la zona horaria es siempre explícita. Los registros válidos de
otros EventID o proveedores se cuentan como omitidos, no como no reconocidos.

Los parsers de Sysmon y PowerShell heredan de WindowsSecurityParser para reutilizar los
lectores; solo cambian _event (y _finish para lo que queda pendiente al terminar).
"""

import codecs
import json
import mmap
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address
from itertools import islice
from typing import Any, BinaryIO

from Evtx.Evtx import FileHeader

from vigil_investigate.domain.events import AuthActivity, Event, OcsfClass, OcsfStatus, TzSource

NAME = "windows_security"
VERSION = 2  # 2: acepta EVTX 3.x de cualquier versión menor (Windows 10/11 escribe 3.2)
PARSER = f"{NAME}@{VERSION}"
PROVIDER = "Microsoft-Windows-Security-Auditing"
STATUS = {4624: OcsfStatus.SUCCESS, 4625: OcsfStatus.FAILURE}
EVTX_MAGIC = b"ElfFile\x00"

# Campo de EventData → atributo del evento (los que no son user/src_ip/process).
_ATTRS = {
    "TargetDomainName": "domain",
    "LogonType": "logon_type",
    "WorkstationName": "workstation",
    "AuthenticationPackageName": "auth_package",
    "LogonProcessName": "logon_process",
    "SubjectUserName": "subject_user",
    "TargetLogonId": "logon_id",
    "Status": "status",
    "SubStatus": "sub_status",
    "FailureReason": "failure_reason",
}
_INTS = {"logon_type"}
# _event lo devuelve para un registro válido que aún no da evento (parte de un bloque).
PENDING: Any = object()
_FRACTION = re.compile(r"(\.\d{6})\d+")  # SystemTime trae 7 decimales; datetime admite 6
_XML_DECL = re.compile(r"^\s*<\?xml[^>]*\?>")


@dataclass(frozen=True)
class Options:
    investigation_id: str
    artifact_id: str


@dataclass
class Stats:
    records: int = 0
    events: int = 0
    skipped: int = 0  # registros válidos fuera de alcance (otro EventID o proveedor)
    unrecognized: int = 0
    formats: set[str] = field(default_factory=set)
    parser: str = PARSER
    scope: str = f"4624/4625 de {PROVIDER}"

    def limitations(self, artifact_id: str) -> list[str]:
        out = []
        if self.unrecognized:
            out.append(
                f"{self.unrecognized} de {self.records} registros (o bloques EVTX) de {artifact_id} no se "
                f"pudieron leer con {self.parser} y no se analizaron"
            )
        if self.skipped:
            out.append(
                f"{self.skipped} registros de {artifact_id} no son {self.scope} y no se analizaron"
            )
        return out


@dataclass
class _Record:
    provider: str | None
    event_id: int | None
    record_id: int | None
    system_time: str | None
    computer: str | None
    data: dict[str, str]
    raw: str
    user_sid: str | None = None  # System/Security/@UserID


def _header_ok(header: FileHeader) -> bool:
    # FileHeader.verify() exige la versión 3.1 y rechaza los EVTX 3.2 de Windows 10/11.
    return (
        header.check_magic()
        and header.major_version() == 3
        and header.header_chunk_size() == 0x1000
        and header.checksum() == header.calculate_checksum()
    )


class WindowsSecurityParser:
    def __init__(self, options: Options) -> None:
        self.options = options
        self.stats = Stats()
        self._refs: set[str] = set()

    def _read(self, f: BinaryIO) -> Iterator["_Record | None"]:
        head = f.read(256)
        f.seek(0)
        if head.startswith(EVTX_MAGIC):
            records, fmt = self._evtx(f), "evtx"
        elif head.removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"{"):
            records, fmt = self._jsonl(f), "jsonl"
        else:
            records, fmt = self._xml(f), "xml"
        self.stats.formats.add(fmt)
        return records

    def parse(self, f: BinaryIO) -> Iterator[Event]:
        for n, record in enumerate(self._read(f), 1):
            self.stats.records += 1
            if record is None:
                self.stats.unrecognized += 1
                continue
            try:
                e = self._event(n, record)
            except ValueError:  # hora ilegible u otro campo que no valida
                self.stats.unrecognized += 1
                continue
            if e is PENDING:
                continue
            if e is None:
                self.stats.skipped += 1
                continue
            self.stats.events += 1
            yield e
        for e in self._finish():
            self.stats.events += 1
            yield e

    def _finish(self) -> Iterator[Event]:
        """Eventos pendientes al acabar el archivo (los bloques de PowerShell)."""
        return iter(())

    def _when(self, r: _Record) -> datetime:
        if not r.system_time:
            raise ValueError("sin SystemTime")
        when = datetime.fromisoformat(_FRACTION.sub(r"\1", r.system_time.strip()))
        if when.utcoffset() is None:
            raise ValueError("SystemTime sin zona")
        return when

    def _ref(self, n: int, r: _Record) -> str:
        ref = f"record:{r.record_id}" if r.record_id is not None else f"entry:{n}"
        if ref in self._refs:  # el mismo registro dos veces en una exportación
            ref = f"{ref}#{n}"
        self._refs.add(ref)
        return ref

    # --- Lectores: cada uno da _Record, o None por cada registro ilegible ---

    def _evtx(self, f: BinaryIO) -> Iterator[_Record | None]:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
            try:
                header = FileHeader(buf, 0)
                chunks = list(header.chunks()) if _header_ok(header) else None
            except Exception:  # noqa: BLE001  # python-evtx lanza struct.error, IndexError…
                chunks = None
            if chunks is None:  # cabecera rota o con checksum que no cuadra
                yield None
                return
            for chunk in chunks:
                try:
                    if not chunk.verify():  # bloque con checksum roto: no se lee
                        yield None
                        continue
                    for record in chunk.records():
                        try:
                            xml = record.xml()
                        except Exception:  # noqa: BLE001  # registro corrupto: se cuenta
                            yield None
                            continue
                        yield _from_xml(xml)
                except Exception:  # noqa: BLE001  # bloque corrupto a mitad de iteración
                    yield None

    def _xml(self, f: BinaryIO) -> Iterator[_Record | None]:
        # ElementTree no resuelve entidades externas, y expat (≥ 2.4) limita su expansión.
        # raw queda como el <Event> vuelto a serializar, no byte a byte.
        parser = ET.XMLPullParser(events=("end",))
        decoder = None
        while True:
            chunk = f.read(1 << 16)
            if decoder is None:
                encoding = "utf-16" if chunk[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
                decoder = codecs.getincrementaldecoder(encoding)("replace")
                # Envoltorio propio para aceptar también <Event> sueltos sin raíz común.
                text = "<_wrap>" + _XML_DECL.sub("", decoder.decode(chunk), count=1)
            else:
                text = decoder.decode(chunk, final=not chunk)
            if not chunk:
                text += "</_wrap>"
            try:
                parser.feed(text.replace("\x00", ""))
                for _, elem in parser.read_events():
                    if _local(elem.tag) == "Event":
                        yield _from_element(elem, ET.tostring(elem, encoding="unicode"))
                        elem.clear()
            except ET.ParseError:
                yield None  # XML roto: el resto del archivo no se puede leer
                return
            if not chunk:
                return

    def _jsonl(self, f: BinaryIO) -> Iterator[_Record | None]:
        for line in f:
            text = line.decode("utf-8-sig", "replace").strip()
            if not text:
                continue
            try:
                yield _from_json(json.loads(text), text)
            except (ValueError, TypeError, KeyError, AttributeError):
                yield None

    # --- Registro → evento ---

    def _event(self, n: int, r: _Record) -> Event | None:
        if r.event_id not in STATUS or (r.provider is not None and r.provider != PROVIDER):
            return None
        when = self._when(r)

        attributes: dict[str, Any] = {"event_id": r.event_id}
        if r.record_id is not None:
            attributes["record_id"] = r.record_id
        for source, name in _ATTRS.items():
            if (value := _value(r.data.get(source))) is not None:
                if name in _INTS and (number := _int(value)) is not None:
                    value = number
                attributes[name] = value
        if port := _int(r.data.get("IpPort")):  # 0 = sin puerto
            attributes["port"] = port
        src_ip = None
        if ip := _value(r.data.get("IpAddress")):
            try:
                src_ip = ip_address(ip)
            except ValueError:
                attributes["ip_raw"] = ip[:255]

        return Event(
            investigation_id=self.options.investigation_id,
            artifact_id=self.options.artifact_id,
            source_ref=self._ref(n, r),
            time_utc=when,
            time_original=r.system_time,
            tz_source=TzSource.EXPLICIT,
            class_uid=OcsfClass.AUTHENTICATION,
            activity_id=AuthActivity.LOGON,
            status_id=STATUS[r.event_id],
            host=_value(r.computer),
            user=_value(r.data.get("TargetUserName")),
            src_ip=src_ip,
            process=_value(r.data.get("ProcessName")),
            attributes=attributes,
            parser=PARSER,
            raw=r.raw,
        )


def _value(value: Any) -> str | None:
    """Windows escribe "-" para un campo vacío."""
    if value is None:
        return None
    text = str(value).replace("\x00", "").strip()
    return None if text in ("", "-") else text


def _int(value: Any) -> int | None:
    text = _value(value)
    return int(text) if text and text.isdigit() and len(text) <= 20 else None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _from_xml(xml: str) -> _Record | None:
    try:
        return _from_element(ET.fromstring(xml), xml)
    except ET.ParseError:
        return None


def _from_element(elem: ET.Element, raw: str) -> _Record | None:
    system = data = None
    for child in elem:
        if _local(child.tag) == "System":
            system = child
        elif _local(child.tag) == "EventData":
            data = child
    if system is None:
        return None
    fields = {_local(c.tag): c for c in system}
    provider = fields.get("Provider")
    time = fields.get("TimeCreated")
    security = fields.get("Security")
    return _Record(
        provider=provider.get("Name") if provider is not None else None,
        event_id=_int(_text(fields.get("EventID"))),
        record_id=_int(_text(fields.get("EventRecordID"))),
        system_time=time.get("SystemTime") if time is not None else None,
        computer=_text(fields.get("Computer")),
        data={d.get("Name", ""): d.text or "" for d in (data if data is not None else [])},
        raw=raw,
        user_sid=security.get("UserID") if security is not None else None,
    )


def _text(elem: ET.Element | None) -> str | None:
    return elem.text if elem is not None else None


def _from_json(obj: dict, raw: str) -> _Record:
    event = obj["Event"]
    system = event["System"]

    def plain(value: Any) -> Any:  # evtx_dump: {"#attributes": {...}, "#text": 4625}
        return value.get("#text") if isinstance(value, dict) else value

    data = event.get("EventData") or {}
    return _Record(
        provider=(system.get("Provider") or {}).get("#attributes", {}).get("Name"),
        event_id=_int(plain(system.get("EventID"))),
        record_id=_int(plain(system.get("EventRecordID"))),
        system_time=(system.get("TimeCreated") or {}).get("#attributes", {}).get("SystemTime"),
        computer=plain(system.get("Computer")),
        data={k: "" if v is None else str(plain(v)) for k, v in data.items() if k != "#attributes"},
        raw=raw,
        user_sid=(system.get("Security") or {}).get("#attributes", {}).get("UserID"),
    )


def provider(f: BinaryIO, limit: int = 1000) -> str | None:
    """Proveedor del primer registro que lo declara, para elegir el parser de un log."""
    reader = WindowsSecurityParser(Options(investigation_id="", artifact_id=""))
    for record in islice(reader._read(f), limit):
        if record is not None and record.provider:
            return record.provider
    return None
