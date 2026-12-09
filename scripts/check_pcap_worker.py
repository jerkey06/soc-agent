"""Genera las capturas sintéticas y prueba el ejecutor real de TShark."""

import io
import ipaddress
import json
import struct
import subprocess
import time
from argparse import ArgumentParser
from base64 import b64decode
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from vigil_investigate.pcap.models import CaptureAnalysis
from vigil_investigate.pcap.queue import MAX_CAPTURE_BYTES, CaptureResult, CaptureStatus, PcapQueue

# Tramas sintéticas creadas en memoria y leídas solo desde la captura.
_ETHERNET = bytes.fromhex("0200000000020200000000010800")
_CLIENT = "192.0.2.10"
_SERVER = "198.51.100.20"
_PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


# Certificado público autofirmado de tls.example para la trama sintética.
_CERTIFICATE = b64decode(
    "MIIBbzCCARSgAwIBAgIBKjAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAt0bHMuZXhhbXBsZTAeFw0yNjEyMDkwMzM2"
    "MTFaFw0yNzEyMDkwMzM2MTFaMBYxFDASBgNVBAMMC3Rscy5leGFtcGxlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD"
    "QgAEYJRyqrRfxcdgQ3HyqZBYXbRM9zxpAL16sXwvg7rfW6wabjosq3WNs44CsErayKMmy5O8DSGkLtBPhSgN26fJ"
    "0aNTMFEwHQYDVR0OBBYEFL8Y6FKbsI3qQqDMJwZkWCj4nhWmMB8GA1UdIwQYMBaAFL8Y6FKbsI3qQqDMJwZkWCj4"
    "nhWmMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAKqyStvZ+LH38hX9Zh2XGdmwa3UQEQIwzJt0"
    "eGVNnKZMAiEA7K+ZHhS/aqnpTWuVOSmTlyWGUksiB19X3+ZouBXjVe4="
)
_CERTIFICATE_SHA256 = "11625b225b18389f8545ccac42ae6203fddb4b741de7a0e4ed1fd11a9d20ac98"


def ipv4(src: str, dst: str, protocol: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        1,
        0,
        64,
        protocol,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return _ETHERNET + header + payload


def udp(src: str, dst: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    header = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    return ipv4(src, dst, 17, header + payload)


def tcp(
    src: str,
    dst: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    *,
    flags: int = 0x18,
    sequence: int = 1,
) -> bytes:
    ack = 1 if flags & 0x10 else 0
    header = struct.pack("!HHIIHHHH", src_port, dst_port, sequence, ack, 0x5000 | flags, 4096, 0, 0)
    return ipv4(src, dst, 6, header + payload)


def client_hello() -> bytes:
    name = b"tls.example"
    server_name = struct.pack("!HBH", 3 + len(name), 0, len(name)) + name
    sni = struct.pack("!HH", 0, len(server_name)) + server_name
    versions = struct.pack("!HHBHH", 43, 5, 4, 0x0304, 0x0303)
    extensions = sni + versions
    data = b"\x03\x03" + bytes(32) + bytes.fromhex("0000041301c02f0100")
    data += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + len(data).to_bytes(3, "big") + data
    return struct.pack("!BHH", 22, 0x0301, len(handshake)) + handshake


def server_handshake() -> bytes:
    hello = bytes.fromhex("0303") + bytes(32) + bytes.fromhex("00c02f000000")
    certificate = len(_CERTIFICATE).to_bytes(3, "big") + _CERTIFICATE
    chain = len(certificate).to_bytes(3, "big") + certificate
    handshake = b"\x02" + len(hello).to_bytes(3, "big") + hello
    handshake += b"\x0b" + len(chain).to_bytes(3, "big") + chain
    return struct.pack("!BHH", 22, 0x0303, len(handshake)) + handshake


def pcap(frames: list[bytes]) -> bytes:
    return _PCAP_HEADER + b"".join(
        struct.pack("<IIII", packet, 0, len(frame), len(frame)) + frame
        for packet, frame in enumerate(frames, 1)
    )


def pcapng(frames: list[bytes]) -> bytes:
    output = bytearray(
        struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
        + struct.pack("<IIHHII", 1, 20, 1, 0, 65535, 20)
    )
    for packet, frame in enumerate(frames, 1):
        padded = frame + bytes((-len(frame)) % 4)
        size = 32 + len(padded)
        high, low = divmod(packet * 1_000_000, 2**32)
        output += struct.pack("<IIIIIII", 6, size, 0, high, low, len(frame), len(frame))
        output += padded + struct.pack("<I", size)
    return bytes(output)


def capture_frames() -> list[bytes]:
    question = b"\x03dns\x07example\x00" + struct.pack("!HH", 1, 1)
    query = struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + question
    answer = struct.pack("!6H", 1, 0x8180, 1, 1, 0, 0) + question
    answer += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + bytes([203, 0, 113, 7])
    request = b"GET /status?fixture=only HTTP/1.1\r\nHost: web.example\r\n\r\n"
    response = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
    return [
        udp(_CLIENT, _SERVER, 45000, 53, query),
        udp(_SERVER, _CLIENT, 53, 45000, answer),
        tcp(_CLIENT, _SERVER, 45001, 80, request),
        tcp(_SERVER, _CLIENT, 80, 45001, response),
        tcp(_CLIENT, _SERVER, 45002, 443, client_hello()),
        tcp(_SERVER, _CLIENT, 443, 45002, server_handshake()),
    ]


def signal_frames() -> list[bytes]:
    local = "10.0.0.10"
    frames = [tcp(local, _SERVER, 45100 + i, 4443, b"", flags=2) for i in range(5)]
    label = b"abcdefghijklmnopqrstuvwxyz0123456789"
    question = bytes([len(label)]) + label + b"\x07example\x00" + struct.pack("!HH", 1, 1)
    query = struct.pack("!6H", 2, 0x0100, 1, 0, 0, 0) + question
    frames.append(udp(local, _SERVER, 45000, 53, query))
    return frames


def volume_frames() -> list[bytes]:
    payload = bytes(60_000)
    return [
        tcp("10.0.0.10", "203.0.113.20", 45200, 42451, payload, sequence=i * len(payload) + 1)
        for i in range(175)
    ]


def check_signals(analysis: CaptureAnalysis) -> None:
    assert not analysis.limited
    assert analysis.encrypted_payload_inspected is False
    findings = {
        finding.kind: finding for finding in analysis.findings if finding.kind != "outbound_volume"
    }
    assert set(findings) == {"beaconing", "anomalous_dns", "unusual_port"}
    beacon = findings["beaconing"]
    assert beacon.packets == [1, 2, 3, 4, 5] and beacon.period_ms == 1000
    assert findings["unusual_port"].destination_port == 4443
    assert findings["anomalous_dns"].packets == [6]


def check_volume(analysis: CaptureAnalysis, signal_count: int, bulk: list[bytes]) -> None:
    (volume,) = (item for item in analysis.findings if item.kind == "outbound_volume")
    assert volume.bytes_out == sum(map(len, bulk))
    assert volume.packets == [signal_count + 1, signal_count + len(bulk)]


def check_fields(analysis: CaptureAnalysis) -> None:
    assert not analysis.limited
    assert not analysis.encrypted_payload_inspected
    assert analysis.findings == []
    assert len(analysis.conversations) == 3
    udp_flow = next(item for item in analysis.conversations if item.transport == "udp")
    assert (udp_flow.a.port, udp_flow.b.port) == (45000, 53)
    assert (udp_flow.packets_a_to_b, udp_flow.packets_b_to_a) == (1, 1)
    assert (udp_flow.first_packet, udp_flow.last_packet) == (1, 2)
    dns_query, dns_answer = analysis.dns
    assert dns_query.packet == 1 and dns_query.query_names == ["dns.example"]
    assert dns_query.query_types == [1] and not dns_query.response
    assert dns_answer.packet == 2 and dns_answer.response and dns_answer.response_code == 0
    assert [str(addr) for addr in dns_answer.addresses] == ["203.0.113.7"]
    http_request, http_response = analysis.http
    assert (http_request.packet, http_request.method, http_request.host, http_request.path) == (
        3,
        "GET",
        "web.example",
        "/status",
    )
    assert http_response.packet == 4 and http_response.status == 204
    tls, tls_server = analysis.tls
    assert tls.packet == 5 and tls.server_name == "tls.example"
    assert tls.offered_versions == ["0x0304", "0x0303"] and tls.negotiated_version is None
    assert tls_server.packet == 6 and tls_server.negotiated_version == "0x0303"
    assert tls_server.certificate_sha256 == [_CERTIFICATE_SHA256]


def check_cli(fixtures: Path, binary: bytes) -> None:
    with TemporaryDirectory() as temp:
        truncated = Path(temp) / "truncated.pcap"
        truncated.write_bytes(binary[:-1])
        oversize = Path(temp) / "oversize.pcap"
        with oversize.open("wb") as stream:
            stream.truncate(MAX_CAPTURE_BYTES + 1)

        experiments = (
            (fixtures / "protocols.pcap", "ok", check_fields),
            (fixtures / "heuristics.pcapng", "ok", check_signals),
            (truncated, "invalid_capture", None),
            (oversize, "too_large", None),
        )
        for sample, status, check in experiments:
            original_size = sample.stat().st_size
            process = subprocess.run(
                ["vigil", "analyze", str(sample), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert process.returncode == (0 if status == "ok" else 1), process.stderr
            report = json.loads(process.stdout)
            assert report["status"] == status
            if check is not None:
                assert report["packets"] == 6
                check(CaptureAnalysis.model_validate(report["analysis"]))
            assert sample.stat().st_size == original_size
            print("vigil analyze", sample.name, status)


def fixture_data() -> dict[str, bytes]:
    frames = capture_frames()
    return {
        "protocols.pcap": pcap(frames),
        "protocols.pcapng": pcapng(frames),
        "heuristics.pcapng": pcapng(signal_frames()),
    }


def main(fixtures: Path) -> None:
    captures = {}
    for name, expected in fixture_data().items():
        captures[name] = (fixtures / name).read_bytes()
        assert captures[name] == expected, f"{name}: regenera con --write-fixtures"

    queue = PcapQueue()
    good = CaptureResult(CaptureStatus.OK, len(capture_frames()))
    binary = captures["protocols.pcap"]
    experiments = (
        ("PCAP", binary, good),
        ("PCAP truncado", binary[:-1], CaptureResult(CaptureStatus.INVALID_CAPTURE)),
        ("PCAPNG", captures["protocols.pcapng"], good),
    )
    for label, capture, expected in experiments:
        job = queue.submit(io.BytesIO(capture))
        result = check_result(queue, job, label, expected)
        if expected.status == CaptureStatus.OK:
            assert result.analysis is not None
            check_fields(result.analysis)

    signals, bulk = signal_frames(), volume_frames()
    frames = signals + bulk
    expected = CaptureResult(CaptureStatus.OK, len(frames))
    for label, encode in (("Heurísticas PCAP", pcap), ("Heurísticas PCAPNG", pcapng)):
        job = queue.submit(io.BytesIO(encode(frames)))
        result = check_result(queue, job, label, expected)
        assert result.analysis is not None
        check_signals(result.analysis)
        check_volume(result.analysis, len(signals), bulk)

    # Publica un archivo disperso para probar el límite real del worker sin copiar 500 MB.
    with TemporaryDirectory(dir=queue.inbox) as stage:
        source = Path(stage) / "data"
        with source.open("wb") as capture:
            capture.truncate(MAX_CAPTURE_BYTES + 1)
        job = f"{time.time_ns():020d}-{uuid4().hex}"
        source.replace(queue.inbox / f"{job}.pcap")
    check_result(queue, job, "PCAP fuera de límite", CaptureResult(CaptureStatus.TOO_LARGE))
    check_cli(fixtures, binary)


def check_result(queue: PcapQueue, job: str, label: str, expected: CaptureResult) -> CaptureResult:
    deadline = time.monotonic() + 30
    while (result := queue.result(job)) is None and time.monotonic() < deadline:
        time.sleep(0.1)
    assert result is not None, label
    assert (result.status, result.packets) == (expected.status, expected.packets), (
        label,
        result,
        expected,
    )
    queue.remove_completed(job)
    print(label, result.status, result.packets)
    return result


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, default=Path("tests/fixtures/pcap"))
    parser.add_argument("--write-fixtures", action="store_true")
    args = parser.parse_args()
    if args.write_fixtures:
        args.fixtures.mkdir(parents=True, exist_ok=True)
        for name, capture in fixture_data().items():
            (args.fixtures / name).write_bytes(capture)
    else:
        main(args.fixtures)
