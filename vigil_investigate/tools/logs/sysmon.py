"""Parser de Sysmon (Microsoft-Windows-Sysmon/Operational).

Eventos: 1 (creación de proceso), 3 (conexión de red) y 22 (consulta DNS). Mismos formatos de
entrada que windows_security (EVTX, XML, JSON Lines de evtx_dump). Los demás EventID se
cuentan como omitidos.
"""

from ipaddress import ip_address
from typing import Any

from vigil_investigate.domain.events import Event, OcsfClass, OcsfStatus, TzSource
from vigil_investigate.tools.logs.windows_security import (
    Options,
    Stats,
    WindowsSecurityParser,
    _int,
    _Record,
    _value,
)

NAME = "sysmon"
VERSION = 1
PARSER = f"{NAME}@{VERSION}"
PROVIDER = "Microsoft-Windows-Sysmon"
# EventID → (class_uid, activity_id). OCSF: Launch = 1, Open = 1, Query = 1.
EVENTS = {
    1: (OcsfClass.PROCESS_ACTIVITY, 1),
    3: (OcsfClass.NETWORK_ACTIVITY, 1),
    22: (OcsfClass.DNS_ACTIVITY, 1),
}

# Campo de EventData → atributo, por EventID.
_ATTRS = {
    1: {
        "CommandLine": "command_line",
        "ParentImage": "parent_image",
        "ParentCommandLine": "parent_command_line",
        "ParentProcessId": "parent_pid",
        "OriginalFileName": "original_file_name",
        "CurrentDirectory": "current_directory",
        "IntegrityLevel": "integrity_level",
        "ParentUser": "parent_user",
    },
    3: {
        "Protocol": "protocol",
        "SourcePort": "src_port",
        "DestinationPort": "dst_port",
        "DestinationHostname": "dst_hostname",
        "SourceHostname": "src_hostname",
    },
    22: {
        "QueryName": "query_name",
        "QueryStatus": "query_status",
        "QueryResults": "query_results",
    },
}
_COMMON = {"ProcessGuid": "process_guid", "ProcessId": "pid", "RuleName": "rule_name"}
_INTS = {"pid", "parent_pid", "src_port", "dst_port", "query_status"}
_HASHES = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256", "IMPHASH": "imphash"}


def hashes(value: str | None) -> dict[str, str]:
    """ "SHA256=AB…,MD5=CD…" → {"sha256": "ab…", "md5": "cd…"}."""
    out = {}
    for item in (value or "").split(","):
        algo, _, digest = item.partition("=")
        if (name := _HASHES.get(algo.strip().upper())) and digest.strip().isalnum():
            out[name] = digest.strip().lower()
    return out


def _ip(value: str | None) -> Any:
    try:
        return ip_address(value) if (value := _value(value)) else None
    except ValueError:
        return None


class SysmonParser(WindowsSecurityParser):
    def __init__(self, options: Options) -> None:
        super().__init__(options)
        self.stats = Stats(parser=PARSER, scope=f"1, 3 o 22 de {PROVIDER}")

    def _event(self, n: int, r: _Record) -> Event | None:
        if r.event_id not in EVENTS or (r.provider is not None and r.provider != PROVIDER):
            return None
        when = self._when(r)
        class_uid, activity = EVENTS[r.event_id]
        attributes: dict[str, Any] = {"event_id": r.event_id}
        if r.record_id is not None:
            attributes["record_id"] = r.record_id
        for source, name in (_COMMON | _ATTRS[r.event_id]).items():
            if (value := _value(r.data.get(source))) is not None:
                if name in _INTS:
                    value = _int(value)
                if value is not None:
                    attributes[name] = value
        status = OcsfStatus.SUCCESS
        if r.event_id == 1:
            attributes |= hashes(r.data.get("Hashes"))
        elif r.event_id == 3:
            initiated = _value(r.data.get("Initiated"))
            if initiated is not None:
                attributes["initiated"] = initiated.lower() == "true"
        elif r.event_id == 22 and attributes.get("query_status") not in (None, 0):
            status = OcsfStatus.FAILURE
        return Event(
            investigation_id=self.options.investigation_id,
            artifact_id=self.options.artifact_id,
            source_ref=self._ref(n, r),
            time_utc=when,
            time_original=r.system_time,
            tz_source=TzSource.EXPLICIT,
            class_uid=class_uid,
            activity_id=activity,
            status_id=status,
            host=_value(r.computer),
            user=_value(r.data.get("User")),
            src_ip=_ip(r.data.get("SourceIp")) if r.event_id == 3 else None,
            dst_ip=_ip(r.data.get("DestinationIp")) if r.event_id == 3 else None,
            process=_value(r.data.get("Image")),
            attributes=attributes,
            parser=PARSER,
            raw=r.raw,
        )
