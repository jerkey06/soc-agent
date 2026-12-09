import hashlib
import io
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa

from vigil_investigate.app.verify import verify_case
from vigil_investigate.core.tools import ToolRunner, default_registry
from vigil_investigate.domain.models import ToolStatus
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import artifact
from vigil_investigate.tools.artifact import DescribeIn, _detect, describe

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
PCAP = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 16


@pytest.mark.parametrize(
    ("head", "kind"),
    [
        (b"ElfFile\x00" + b"\x00" * 20, "windows_evtx"),
        (PCAP, "pcap"),
        (b"\xa1\xb2\xc3\xd4" + b"\x00" * 20, "pcap"),
        (b"\x0a\x0d\x0d\x0a" + b"\x00" * 20, "pcapng"),
        (b"\x1f\x8b\x08\x00", "gzip"),
        (b"PK\x03\x04", "zip"),
        (b'  {"rule": "brute force"}', "json"),
        (b"Received: from mx\r\nFrom: a@b.c\r\nSubject: factura\r\n\r\nhola", "email"),
        (b"Dec  8 12:00:01 srv sshd[1]: Failed password for root", "text"),
        ("contraseña".encode()[:-1], "text"),  # carácter multibyte cortado al final
        (b"\xff\xfe\x00\x81\x00", "binary"),
        (b"", "empty"),
    ],
)
def test_detects_type_by_signature(head, kind):
    assert _detect(head)[0] == kind


def test_name_does_not_affect_detection():
    # El nombre viene de fuera: un .pcap que en realidad es texto se describe como texto.
    assert _detect(b"no soy un pcap")[0] == "text"


class _Ctx:
    case_id = CASE_ID

    def __init__(self, data):
        self.data = data

    def open_artifact(self, artifact_id):
        return io.BytesIO(self.data)


def test_describe_hashes_the_whole_file():
    data = PCAP + b"x" * (3 * 1024 * 1024)  # más grande que un bloque
    out = describe(DescribeIn(artifact_id="ART-1"), _Ctx(data))
    assert out.data.sha256 == hashlib.sha256(data).hexdigest()
    assert out.data.size_bytes == len(data)
    assert out.summary["detected_type"] == "pcap" and out.limitations == []


def test_compressed_files_are_flagged():
    out = describe(DescribeIn(artifact_id="ART-1"), _Ctx(b"\x1f\x8b\x08\x00rest"))
    assert "no se descomprimió" in out.limitations[0]


def test_default_registry_has_artifact_describe():
    assert default_registry().get("artifact.describe") is not None


def test_end_to_end_tool_leaves_verifiable_evidence(conn, tmp_path):
    """Criterio de salida de H1: una herramienta deja evidencia verificable."""
    store = ArtifactStore(tmp_path)
    sha, size = store.put(io.BytesIO(PCAP))
    conn.execute(
        sa.insert(artifact).values(
            id="ART-1",
            investigation_id=CASE_ID,
            sha256=sha,
            name="capture.pcap",
            size_bytes=size,
            media_type="application/octet-stream",
            added_at=datetime.now(UTC),
        )
    )
    result = ToolRunner(default_registry(), store).run(
        conn, CASE_ID, "artifact.describe", {"artifact_id": "ART-1"}
    )
    assert result.status is ToolStatus.OK
    assert result.summary["sha256"] == sha and result.summary["detected_type"] == "pcap"
    assert len(result.evidence_ids) == 1

    report = verify_case(conn, store, CASE_ID)
    assert report.ok, report.problems
    assert (report.ledger_entries, report.artifacts) == (1, 1)
    assert ledger.entries(conn, CASE_ID)[0].content["tool"] == "artifact.describe"
