"""Heurísticas pasivas sobre los metadatos visibles de una captura."""

from collections import Counter, deque
from dataclasses import dataclass
from decimal import Decimal
from ipaddress import IPv4Address, IPv6Address, ip_network
from itertools import pairwise
from math import log2
from statistics import median

from vigil_investigate.pcap.models import (
    MAX_FINDINGS_PER_RULE,
    BeaconFinding,
    DnsFinding,
    Endpoint,
    Finding,
    FlowTransport,
    PortFinding,
    Transport,
    VolumeFinding,
)

_IP = IPv4Address | IPv6Address
_Flow = tuple[_IP, _IP, FlowTransport, int]
_LOCAL_NETWORKS = tuple(
    map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
)
_COMMON_PORTS = {
    "tcp": frozenset({20, 21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 853, 993, 995, 8080, 8443}),
    "udp": frozenset({53, 67, 68, 123, 161, 162, 443, 500, 853, 1900, 4500, 5353, 5355}),
}
_MAX_GROUPS = 128
_MIN_SAMPLES = 5
_MIN_PERIOD = Decimal(1)
_JITTER = Decimal("0.10")
_MIN_EGRESS_BYTES = 10 * 1024 * 1024
_BROADCAST = IPv4Address("255.255.255.255")


def _local(ip: _IP) -> bool:
    return any(ip in network for network in _LOCAL_NETWORKS)


def _outside(ip: _IP) -> bool:
    return not (
        _local(ip)
        or ip.is_multicast
        or ip.is_link_local
        or ip.is_loopback
        or ip.is_unspecified
        or ip == _BROADCAST
    )


def _high_entropy(name: str) -> bool:
    for label in name.casefold().split("."):
        if len(label) < 32:
            continue
        counts = Counter(label)
        entropy = log2(len(label)) - sum(count * log2(count) for count in counts.values()) / len(
            label
        )
        if entropy >= 3.5:
            return True
    return False


@dataclass
class _Egress:
    total: int
    first_packet: int
    last_packet: int


class Heuristics:
    def __init__(self) -> None:
        self._samples: dict[_Flow, deque[tuple[int, Decimal]] | None] = {}
        self._egress: dict[tuple[_IP, _IP], _Egress] = {}
        self._findings: dict[tuple, Finding] = {}
        self._counts: Counter[str] = Counter()
        self.limited = False

    def _record(self, key: tuple, finding: Finding) -> None:
        if key in self._findings:
            return
        if self._counts[finding.kind] == MAX_FINDINGS_PER_RULE:
            self.limited = True
            return
        self._counts[finding.kind] += 1
        self._findings[key] = finding

    def _periodicity(self, flow: _Flow, packet: int, epoch: str) -> None:
        if flow not in self._samples:
            if len(self._samples) == _MAX_GROUPS:
                self.limited = True
                return
            self._samples[flow] = deque(maxlen=_MIN_SAMPLES)
        samples = self._samples[flow]
        if samples is None:
            return
        stamp = Decimal(epoch)
        if samples and stamp <= samples[-1][1]:
            samples.clear()
        samples.append((packet, stamp))
        if len(samples) < _MIN_SAMPLES:
            return
        gaps = [current - previous for (_, previous), (_, current) in pairwise(samples)]
        period = median(gaps)
        if period < _MIN_PERIOD or any(abs(gap - period) > period * _JITTER for gap in gaps):
            return
        source_ip, destination_ip, protocol, port = flow
        self._record(
            ("beaconing", flow),
            BeaconFinding(
                source_ip=source_ip,
                destination_ip=destination_ip,
                transport=protocol,
                destination_port=port,
                packets=[number for number, _ in samples],
                period_ms=round(period * 1000),
            ),
        )
        self._samples[flow] = None

    def _volume(self, pair: tuple[_IP, _IP], packet: int, size: int) -> None:
        item = self._egress.get(pair)
        if item is None:
            if len(self._egress) == _MAX_GROUPS:
                self.limited = True
                return
            self._egress[pair] = _Egress(size, packet, packet)
        else:
            item.total += size
            item.last_packet = packet

    def observe_flow(
        self,
        source: Endpoint,
        destination: Endpoint,
        transport: Transport,
        *,
        packet: int,
        epoch: str | None,
        size: int,
        new_flow: bool,
        initial_syn: bool,
    ) -> None:
        src, dst = source.ip, destination.ip
        if not _local(src) or not _outside(dst):
            return
        self._volume((src, dst), packet, size)

        port = destination.port
        if transport not in ("tcp", "udp") or not port:
            return
        flow = (src, dst, transport, port)
        starts = initial_syn if transport == "tcp" else new_flow
        if starts and port not in _COMMON_PORTS[transport]:
            self._record(
                ("unusual_port", flow),
                PortFinding(
                    source_ip=src,
                    destination_ip=dst,
                    transport=transport,
                    destination_port=port,
                    packets=[packet],
                ),
            )
        if epoch is not None and (initial_syn or transport == "udp"):
            self._periodicity(flow, packet, epoch)

    def observe_dns(self, source: Endpoint | None, packet: int, names: list[str]) -> None:
        src = source.ip if source is not None else None
        for name in names:
            if _high_entropy(name):
                self._record(
                    ("anomalous_dns", src, name.rstrip(".").casefold()),
                    DnsFinding(source_ip=src, packets=[packet], query_name=name),
                )

    def finish(self) -> list[Finding]:
        for pair, entry in sorted(self._egress.items(), key=lambda item: -item[1].total):
            if entry.total < _MIN_EGRESS_BYTES:
                break
            self._record(
                ("outbound_volume", pair),
                VolumeFinding(
                    source_ip=pair[0],
                    destination_ip=pair[1],
                    packets=[entry.first_packet, entry.last_packet],
                    bytes_out=entry.total,
                ),
            )
        return list(self._findings.values())
