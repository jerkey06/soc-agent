"""Campos acotados que el ejecutor devuelve a la aplicación."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, StringConstraints

MAX_PACKETS = 1_000_000
MAX_CONVERSATIONS = 128
MAX_OBSERVATIONS = 64
MAX_VALUES = 4
MAX_TEXT = 256
MAX_FINDINGS_PER_RULE = 16

Packet = Annotated[int, Field(ge=1, le=MAX_PACKETS)]
Port = Annotated[int, Field(ge=0, le=65535)]
Text = Annotated[str, StringConstraints(max_length=MAX_TEXT)]
Epoch = Annotated[str, StringConstraints(pattern=r"^-?[0-9]{1,20}(\.[0-9]{1,12})?$")]
Version = Annotated[str, StringConstraints(pattern=r"^0x[0-9a-f]{4}$")]
SHA256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
FlowTransport = Literal["tcp", "udp"]
Transport = Literal["tcp", "udp", "ip"]
Section = Literal["conversations", "dns", "http", "tls", "fields", "heuristics"]


class WireModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Endpoint(WireModel):
    ip: IPvAnyAddress
    port: Port | None = None


class Conversation(WireModel):
    transport: Transport
    a: Endpoint
    b: Endpoint
    first_packet: Packet
    last_packet: Packet
    first_time_epoch: Epoch | None = None
    last_time_epoch: Epoch | None = None
    packets_a_to_b: Annotated[int, Field(ge=0, le=MAX_PACKETS)] = 0
    packets_b_to_a: Annotated[int, Field(ge=0, le=MAX_PACKETS)] = 0
    bytes_a_to_b: Annotated[int, Field(ge=0, le=MAX_PACKETS * (2**32 - 1))] = 0
    bytes_b_to_a: Annotated[int, Field(ge=0, le=MAX_PACKETS * (2**32 - 1))] = 0


class Observation(WireModel):
    packet: Packet
    time_epoch: Epoch | None = None
    source: Endpoint | None = None
    destination: Endpoint | None = None


class DnsObservation(Observation):
    query_names: Annotated[list[Text], Field(max_length=MAX_VALUES)]
    query_types: Annotated[list[int], Field(max_length=MAX_VALUES)]
    response: bool
    response_code: int | None = None
    addresses: Annotated[list[IPvAnyAddress], Field(max_length=MAX_VALUES)]
    cnames: Annotated[list[Text], Field(max_length=MAX_VALUES)]


class HttpObservation(Observation):
    method: Text | None = None
    host: Text | None = None
    path: Text | None = None
    status: Annotated[int, Field(ge=100, le=999)] | None = None


class TlsObservation(Observation):
    server_name: Text | None = None
    record_version: Version | None = None
    offered_versions: Annotated[list[Version], Field(max_length=MAX_VALUES)]
    negotiated_version: Version | None = None
    certificate_sha256: Annotated[list[SHA256], Field(max_length=MAX_VALUES)]


class Signal(WireModel):
    packets: Annotated[list[Packet], Field(min_length=1, max_length=5)]


class FlowFinding(Signal):
    source_ip: IPvAnyAddress
    destination_ip: IPvAnyAddress
    transport: FlowTransport
    destination_port: Port


class BeaconFinding(FlowFinding):
    kind: Literal["beaconing"] = "beaconing"
    period_ms: Annotated[int, Field(ge=1000)]


class DnsFinding(Signal):
    kind: Literal["anomalous_dns"] = "anomalous_dns"
    source_ip: IPvAnyAddress | None
    query_name: Text


class PortFinding(FlowFinding):
    kind: Literal["unusual_port"] = "unusual_port"


class VolumeFinding(Signal):
    kind: Literal["outbound_volume"] = "outbound_volume"
    source_ip: IPvAnyAddress
    destination_ip: IPvAnyAddress
    bytes_out: Annotated[int, Field(ge=1, le=MAX_PACKETS * (2**32 - 1))]


Finding = Annotated[
    BeaconFinding | DnsFinding | PortFinding | VolumeFinding, Field(discriminator="kind")
]


class CaptureAnalysis(WireModel):
    conversations: Annotated[list[Conversation], Field(max_length=MAX_CONVERSATIONS)]
    dns: Annotated[list[DnsObservation], Field(max_length=MAX_OBSERVATIONS)]
    http: Annotated[list[HttpObservation], Field(max_length=MAX_OBSERVATIONS)]
    tls: Annotated[list[TlsObservation], Field(max_length=MAX_OBSERVATIONS)]
    limited: Annotated[list[Section], Field(max_length=6)]
    findings: Annotated[list[Finding], Field(max_length=4 * MAX_FINDINGS_PER_RULE)] = Field(
        default_factory=list
    )
    encrypted_payload_inspected: Literal[False] = False
