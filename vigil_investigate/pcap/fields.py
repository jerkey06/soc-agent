"""Normaliza los campos permitidos del JSON por trama de TShark."""

import hashlib
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from vigil_investigate.pcap.heuristics import Heuristics
from vigil_investigate.pcap.models import (
    MAX_CONVERSATIONS,
    MAX_OBSERVATIONS,
    MAX_TEXT,
    MAX_VALUES,
    CaptureAnalysis,
    Conversation,
    DnsObservation,
    Endpoint,
    HttpObservation,
    Section,
    TlsObservation,
    Transport,
)

TSHARK_FIELDS = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.analysis.retransmission",
    "udp.srcport",
    "udp.dstport",
    "dns.flags.response",
    "dns.flags.rcode",
    "dns.qry.name",
    "dns.qry.type",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
    "http.host",
    "http.request.method",
    "http.request.uri",
    "http.response.code",
    "tls.record.version",
    "tls.handshake.version",
    "tls.handshake.type",
    "tls.handshake.extensions_server_name",
    "tls.handshake.extensions.supported_version",
    "tls.handshake.certificate",
)
_EPOCH = re.compile(r"-?[0-9]{1,20}(\.[0-9]{1,12})?")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_VERSION = re.compile(r"0x[0-9a-f]{4}")


def _fields(layers: dict, field: str) -> list[str]:
    values = layers.get(field.replace(".", "_"), [])
    if not isinstance(values, list):
        raise TypeError("Campo de TShark inválido")
    if not all(isinstance(value, str) for value in values):
        raise ValueError("Campo de TShark inválido")
    return values


def _first(layers: dict, field: str) -> str | None:
    values = _fields(layers, field)
    return values[0] if values else None


def _int(value: str | None, maximum: int = 65535) -> int | None:
    if value is None or len(value) > 12:
        return None
    try:
        result = int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError:
        return None
    return result if 0 <= result <= maximum else None


def _ip(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value or len(value) > 45 or "%" in value:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _version(value: str | None) -> str | None:
    if value and _VERSION.fullmatch(value.lower()):
        return value.lower()
    return None


def _network(layers: dict) -> tuple[Endpoint | None, Endpoint | None, Transport]:
    protocols = (_first(layers, "frame.protocols") or "").split(":")
    family = next((name for name in protocols if name in {"ip", "ipv6"}), None)
    if family is None:
        return None, None, "ip"
    source = _ip(_first(layers, f"{family}.src"))
    destination = _ip(_first(layers, f"{family}.dst"))
    if source is None or destination is None:
        return None, None, "ip"
    # Un segundo encabezado IP delimita un túnel y sus puertos interiores.
    layer = next(
        (
            name
            for name in protocols[protocols.index(family) + 1 :]
            if name in {"tcp", "udp", "ip", "ipv6"}
        ),
        "ip",
    )
    if layer in {"tcp", "udp"}:
        src = _int(_first(layers, f"{layer}.srcport"))
        dst = _int(_first(layers, f"{layer}.dstport"))
        if src is not None and dst is not None:
            return Endpoint(ip=source, port=src), Endpoint(ip=destination, port=dst), layer
    return Endpoint(ip=source), Endpoint(ip=destination), "ip"


def _end_key(endpoint: Endpoint) -> tuple[str, int]:
    return str(endpoint.ip), -1 if endpoint.port is None else endpoint.port


def _http_path(uri: str | None) -> str | None:
    if uri and "://" in uri and not uri.startswith("/"):
        try:
            uri = urlsplit(uri).path or "/"
        except ValueError:
            return None
    if uri and (uri.startswith("/") or uri == "*"):
        return uri.partition("?")[0].partition("#")[0]
    return None


class FieldCollector:
    def __init__(self) -> None:
        self.conversations: dict[tuple, Conversation] = {}
        self.dns: list[DnsObservation] = []
        self.http: list[HttpObservation] = []
        self.tls: list[TlsObservation] = []
        self.limited: set[Section] = set()
        self.heuristics = Heuristics()

    def _text(self, value: str | None) -> str | None:
        if not value:
            return None
        if len(value) > MAX_TEXT:
            self.limited.add("fields")
        return _CTRL.sub("", value[:MAX_TEXT]) or None

    def _take(self, values: list[Any]) -> list[Any]:
        if len(values) > MAX_VALUES:
            self.limited.add("fields")
        return values[:MAX_VALUES]

    def _room(self, section: Section, size: int, maximum: int = MAX_OBSERVATIONS) -> bool:
        if size < maximum:
            return True
        self.limited.add(section)
        return False

    def _conversation(
        self, src: Endpoint, dst: Endpoint, transport: Transport, ref: dict, size: int
    ) -> bool:
        forward = _end_key(src) <= _end_key(dst)
        a, b = (src, dst) if forward else (dst, src)
        key = (transport, _end_key(a), _end_key(b))
        item = self.conversations.get(key)
        if item is None:
            if not self._room("conversations", len(self.conversations), MAX_CONVERSATIONS):
                return False
            item = self.conversations[key] = Conversation(
                transport=transport,
                a=a,
                b=b,
                first_packet=ref["packet"],
                last_packet=ref["packet"],
                first_time_epoch=ref["time_epoch"],
            )
        item.last_packet = ref["packet"]
        item.last_time_epoch = ref["time_epoch"]
        if forward:
            item.packets_a_to_b += 1
            item.bytes_a_to_b += size
        else:
            item.packets_b_to_a += 1
            item.bytes_b_to_a += size
        return item.first_packet == ref["packet"]

    def _dns(self, layers: dict, ref: dict) -> None:
        flag = _first(layers, "dns.flags.response")
        if flag not in {"False", "True"}:
            return
        names = [
            text
            for value in self._take(_fields(layers, "dns.qry.name"))
            if (text := self._text(value))
        ]
        if flag == "False":
            self.heuristics.observe_dns(ref["source"], ref["packet"], names)
        if not self._room("dns", len(self.dns)):
            return
        self.dns.append(
            DnsObservation(
                **ref,
                response=flag == "True",
                response_code=_int(_first(layers, "dns.flags.rcode")) if flag == "True" else None,
                query_names=names,
                query_types=[
                    n
                    for v in self._take(_fields(layers, "dns.qry.type"))
                    if (n := _int(v)) is not None
                ],
                addresses=[
                    addr
                    for v in self._take(_fields(layers, "dns.a") + _fields(layers, "dns.aaaa"))
                    if (addr := _ip(v)) is not None
                ],
                cnames=[
                    text
                    for v in self._take(_fields(layers, "dns.cname"))
                    if (text := self._text(v))
                ],
            )
        )

    def _http(self, layers: dict, ref: dict) -> None:
        method = _first(layers, "http.request.method")
        status = _int(_first(layers, "http.response.code"), 999)
        if not (method or (status is not None and status >= 100)) or not self._room(
            "http", len(self.http)
        ):
            return
        host = _first(layers, "http.host")
        self.http.append(
            HttpObservation(
                **ref,
                method=self._text(method),
                host=self._text(host.rsplit("@", 1)[-1]) if host else None,
                path=self._text(_http_path(_first(layers, "http.request.uri"))),
                status=status if status is not None and status >= 100 else None,
            )
        )

    def _tls(self, layers: dict, ref: dict) -> None:
        record = _version(_first(layers, "tls.record.version"))
        handshake = _first(layers, "tls.handshake.type")
        if not (record or handshake) or not self._room("tls", len(self.tls)):
            return
        versions = [
            v
            for raw in self._take(_fields(layers, "tls.handshake.extensions.supported_version"))
            if (v := _version(raw))
        ]
        legacy = _version(_first(layers, "tls.handshake.version"))
        if not versions and legacy is not None:
            versions = [legacy]
        fingerprints = []
        for raw in self._take(_fields(layers, "tls.handshake.certificate")):
            try:
                certificate = bytes.fromhex(raw.replace(":", ""))
            except ValueError:
                self.limited.add("fields")
                continue
            if certificate:
                fingerprints.append(hashlib.sha256(certificate).hexdigest())
        self.tls.append(
            TlsObservation(
                **ref,
                record_version=record,
                server_name=self._text(_first(layers, "tls.handshake.extensions_server_name")),
                offered_versions=versions if handshake == "1" else [],
                negotiated_version=(
                    (versions[0] if versions else None) if handshake == "2" else None
                ),
                certificate_sha256=fingerprints,
            )
        )

    def add(self, layers: dict, number: int) -> None:
        start = _first(layers, "frame.time_epoch")
        source, destination, transport = _network(layers)
        ref = {
            "packet": number,
            "time_epoch": start if start and _EPOCH.fullmatch(start) else None,
            "source": source,
            "destination": destination,
        }
        size = _int(_first(layers, "frame.len"), 2**32 - 1)
        if source is not None and destination is not None and size is not None:
            new_flow = self._conversation(source, destination, transport, ref, size)
            flags = (_int(_first(layers, "tcp.flags")) or 0) if transport == "tcp" else 0
            syn_without_ack = flags & 0x12 == 0x02
            initial_syn = syn_without_ack and "tcp_analysis_retransmission" not in layers
            self.heuristics.observe_flow(
                source,
                destination,
                transport,
                packet=number,
                epoch=ref["time_epoch"],
                size=size,
                new_flow=new_flow,
                initial_syn=initial_syn,
            )
        self._dns(layers, ref)
        self._http(layers, ref)
        self._tls(layers, ref)

    def finish(self) -> CaptureAnalysis:
        findings = self.heuristics.finish()
        if self.heuristics.limited:
            self.limited.add("heuristics")
        return CaptureAnalysis(
            findings=findings,
            conversations=list(self.conversations.values()),
            dns=self.dns,
            http=self.http,
            tls=self.tls,
            limited=sorted(self.limited),
        )
