from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vigil_investigate.domain.models import Investigation, InvestigationState, LedgerEntry

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
HASH = "a" * 64


def test_investigation_defaults_to_received():
    inv = Investigation(id="INC-00001", created_at=NOW, updated_at=NOW)
    assert inv.state is InvestigationState.RECIBIDA


def test_naive_timestamps_rejected():
    with pytest.raises(ValidationError):
        Investigation(id="INC-00001", created_at=datetime(2026, 12, 8), updated_at=NOW)


def test_records_are_immutable():
    inv = Investigation(id="INC-00001", created_at=NOW, updated_at=NOW)
    with pytest.raises(ValidationError):
        inv.state = InvestigationState.CERRADA
    assert inv.model_copy(update={"state": "CERRADA"}).state == "CERRADA"


@pytest.mark.parametrize("bad", ["A" * 64, "a" * 63, "g" * 64])
def test_ledger_rejects_malformed_hashes(bad):
    with pytest.raises(ValidationError):
        LedgerEntry(
            investigation_id="INC-00001",
            seq=1,
            entry_type="artifact_added",
            content={},
            content_hash=bad,
            prev_hash=None,
            entry_hash=HASH,
            created_at=NOW,
        )


def test_ledger_seq_starts_at_one():
    with pytest.raises(ValidationError):
        LedgerEntry(
            investigation_id="INC-00001",
            seq=0,
            entry_type="artifact_added",
            content={},
            content_hash=HASH,
            prev_hash=None,
            entry_hash=HASH,
            created_at=NOW,
        )
