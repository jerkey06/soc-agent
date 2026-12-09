"""Regresiones de las heurísticas sobre los campos normalizados de TShark."""

from vigil_investigate.pcap.fields import FieldCollector
from vigil_investigate.pcap.models import CaptureAnalysis

_SRC = "10.0.0.10"
_DST = "198.51.100.20"
_LABEL = "abcdefghijklmnopqrstuvwxyz0123456789.example"


def tcp(collector, packet, when, *, port=4443, flags="0x0002", retransmitted=False):
    layers = {
        "frame_protocols": ["eth:ip:tcp"],
        "frame_time_epoch": [str(when)],
        "frame_len": ["60"],
        "ip_src": [_SRC],
        "ip_dst": [_DST],
        "tcp_srcport": [str(45000 + packet)],
        "tcp_dstport": [str(port)],
        "tcp_flags": [flags],
    }
    if retransmitted:
        layers["tcp_analysis_retransmission"] = [""]
    collector.add(layers, packet)


def test_beacon_groups_changing_source_ports_and_ignores_tcp_control_packets():
    collector = FieldCollector()
    for packet, timestamp in enumerate([100, 110, 120, 131], 1):
        tcp(collector, packet, timestamp)
    tcp(collector, 5, 132, flags="0x0012")
    tcp(collector, 6, 133, retransmitted=True)
    tcp(collector, 7, 140)
    port, beacon = collector.finish().findings
    assert port.kind == "unusual_port" and port.packets == [1]
    assert (port.transport, port.destination_port) == ("tcp", 4443)
    assert beacon.kind == "beaconing" and beacon.packets == [1, 2, 3, 4, 7]
    assert beacon.period_ms == 10000


def test_irregular_syn_to_common_port_has_no_finding():
    collector = FieldCollector()
    for packet, timestamp in enumerate([100, 100, 105, 140, 141, 170, 171], 1):
        tcp(collector, packet, timestamp, port=443)
    assert collector.finish().findings == []


def test_dns_checks_queries_after_the_observation_limit_and_ignores_responses():
    collector = FieldCollector()
    for packet in range(1, 65):
        collector.add(
            {"dns_flags_response": ["False"], "dns_qry_name": ["a" * 40 + ".example"]}, packet
        )
    for packet, flag in [(65, "True"), (66, "False"), (67, "False")]:
        collector.add({"dns_flags_response": [flag], "dns_qry_name": [_LABEL]}, packet)
    analysis = collector.finish()
    (finding,) = analysis.findings
    assert finding.kind == "anomalous_dns"
    assert finding.query_name == _LABEL and finding.packets == [66]
    assert analysis.limited == ["dns"]
    assert CaptureAnalysis.model_validate_json(analysis.model_dump_json()) == analysis


def test_existing_results_without_findings_still_load():
    analysis = CaptureAnalysis.model_validate(
        {"conversations": [], "dns": [], "http": [], "tls": [], "limited": []}
    )
    assert analysis.findings == []
    assert analysis.encrypted_payload_inspected is False


def test_volume_sums_only_outbound_frames_for_the_same_pair(monkeypatch):
    monkeypatch.setattr("vigil_investigate.pcap.heuristics._MIN_EGRESS_BYTES", 200)
    collector = FieldCollector()

    def packet(number, source, destination, length):
        collector.add(
            {
                "frame_protocols": ["eth:ipv6"],
                "frame_len": [str(length)],
                "ipv6_src": [source],
                "ipv6_dst": [destination],
            },
            number,
        )

    local, remote = "fd00::10", "2001:db8::20"
    packet(1, local, remote, 100)
    packet(2, remote, local, 1000)
    packet(3, local, "2001:db8::21", 190)
    packet(4, local, "ff02::1", 1000)
    packet(5, local, "fd00::20", 1000)
    packet(6, local, remote, 100)
    (volume,) = collector.finish().findings
    assert volume.kind == "outbound_volume"
    assert volume.packets == [1, 6] and volume.bytes_out == 200


def test_findings_are_bounded_per_rule():
    collector = FieldCollector()
    for packet in range(1, 18):
        tcp(collector, packet, packet, port=4400 + packet)
    analysis = collector.finish()
    assert len(analysis.findings) == 16
    assert analysis.limited == ["heuristics"]
