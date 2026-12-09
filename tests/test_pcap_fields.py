"""Pruebas de límites y metadatos TLS extraídos por trama."""

import hashlib

from vigil_investigate.pcap import fields


def test_tls_certificate_fingerprint_and_negotiated_version():
    collector = fields.FieldCollector()
    collector.add(
        {
            "tls_record_version": ["0x0303"],
            "tls_handshake_version": ["0x0303"],
            "tls_handshake_type": ["2", "11"],
            "tls_handshake_extensions_supported_version": ["0x0304"],
            "tls_handshake_certificate": ["08:0a:0b"],
        },
        2,
    )
    (tls,) = collector.finish().tls
    assert tls.packet == 2
    assert tls.negotiated_version == "0x0304"
    assert tls.offered_versions == []
    assert tls.certificate_sha256 == [hashlib.sha256(bytes([8, 10, 11])).hexdigest()]
    assert "08:0a:0b" not in tls.model_dump_json()


def test_observations_and_fields_are_bounded(monkeypatch):
    monkeypatch.setattr(fields, "MAX_TEXT", 4)
    collector = fields.FieldCollector()
    collector.add({"dns_flags_response": ["False"], "dns_qry_name": ["long.example"]}, 1)
    for packet in range(2, fields.MAX_OBSERVATIONS + 2):
        collector.add({"dns_flags_response": ["False"], "dns_qry_name": ["dns"]}, packet)
    analysis = collector.finish()
    assert len(analysis.dns) == fields.MAX_OBSERVATIONS
    assert analysis.dns[0].query_names == ["long"]
    assert analysis.limited == ["dns", "fields"]


def test_inner_ports_are_excluded_from_outer_ip_conversation():
    collector = fields.FieldCollector()
    collector.add(
        {
            "frame_protocols": ["eth:ipv6:ip:tcp:http"],
            "frame_len": ["100"],
            "ipv6_src": ["2001:db8::1"],
            "ipv6_dst": ["2001:db8::2"],
            "ip_src": ["192.0.2.10"],
            "ip_dst": ["198.51.100.20"],
            "tcp_srcport": ["40000"],
            "tcp_dstport": ["80"],
        },
        1,
    )
    (conversation,) = collector.finish().conversations
    assert conversation.transport == "ip"
    assert conversation.a.port is None and conversation.b.port is None
    assert str(conversation.a.ip) == "2001:db8::1"
    assert conversation.bytes_a_to_b == 100
