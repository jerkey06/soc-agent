"""Comprueba los tamaños límite del generador sin lanzar el benchmark largo."""

import struct

import pytest

from scripts.benchmark_h511 import write_pcap


@pytest.mark.parametrize("size", [82, 1554, 1555, 1590, 3100, 7600])
def test_synthetic_pcap_matches_requested_size(tmp_path, size):
    path = tmp_path / "sample.pcap"
    count = write_pcap(path, size)
    assert path.stat().st_size == size

    with path.open("rb") as stream:
        assert stream.read(24)[:4] == b"\xd4\xc3\xb2\xa1"
        for _ in range(count):
            _, _, captured, original = struct.unpack("<IIII", stream.read(16))
            assert 42 <= captured == original <= 1514
            frame = stream.read(captured)
            assert len(frame) == captured
            assert frame[26:34] == bytes((192, 0, 2, 10, 198, 51, 100, 20))
        assert stream.read() == b""
