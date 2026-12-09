from datetime import UTC, datetime, timedelta, timezone

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import ProgrammingError

from vigil_investigate.evidence import ledger

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
T0 = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)


def _chain(n=3):
    chain, prev = [], None
    for i in range(n):
        prev = ledger.make_entry(
            prev, CASE_ID, "artifact_added", {"artifact_id": f"ART-{i}"}, T0 + timedelta(i)
        )
        chain.append(prev)
    return chain


# --- Sin base de datos ---


def test_canonical_json_ignores_key_order():
    assert ledger.canonical_json({"b": 1, "a": [1, "ñ"]}) == ledger.canonical_json(
        {"a": [1, "ñ"], "b": 1}
    )


def test_canonical_json_rejects_floats_anywhere():
    with pytest.raises(TypeError):
        ledger.canonical_json({"a": [{"score": 0.5}]})


def test_intact_chain_verifies():
    chain = _chain()
    assert [e.seq for e in chain] == [1, 2, 3]
    assert chain[0].prev_hash is None and chain[1].prev_hash == chain[0].entry_hash
    assert ledger.verify_chain(chain) == []


def test_altered_content_is_detected():
    chain = _chain()
    chain[1] = chain[1].model_copy(update={"content": {"artifact_id": "ART-X"}})
    assert ledger.verify_chain(chain) == ["entrada 2: el contenido no coincide con content_hash"]


def test_rehashing_one_entry_breaks_the_next_link():
    chain = _chain()
    forged = ledger.make_entry(chain[0], CASE_ID, "artifact_added", {"artifact_id": "X"}, T0)
    chain[1] = forged
    assert ledger.verify_chain(chain) == [
        "entrada 3: prev_hash no coincide con la entrada anterior"
    ]


def test_removed_entry_is_detected():
    chain = _chain()
    del chain[1]
    problems = ledger.verify_chain(chain)
    assert "entrada 3: se esperaba la secuencia 2 (falta o sobra una entrada)" in problems
    assert "entrada 3: prev_hash no coincide con la entrada anterior" in problems


def test_altered_metadata_is_detected():
    chain = _chain()
    chain[2] = chain[2].model_copy(update={"entry_type": "evidence_created"})
    assert ledger.verify_chain(chain) == ["entrada 3: entry_hash no coincide con sus campos"]


def test_hash_does_not_depend_on_the_timestamp_zone():
    mexico = T0.astimezone(timezone(timedelta(hours=-6)))
    a = ledger.make_entry(None, CASE_ID, "t", {}, T0)
    b = ledger.make_entry(None, CASE_ID, "t", {}, mexico)
    assert a.entry_hash == b.entry_hash


# --- Con PostgreSQL ---


def test_append_and_read_back_verifies(conn):
    conn.execute(sa.text("SET LOCAL TIME ZONE 'America/Mexico_City'"))  # lectura en otra zona
    for i in range(3):
        ledger.append(conn, CASE_ID, "artifact_added", {"artifact_id": f"ART-{i}", "n": i})
    stored = ledger.entries(conn, CASE_ID)
    assert [e.seq for e in stored] == [1, 2, 3]
    assert ledger.verify_chain(stored) == []


def test_append_requires_existing_case(conn):
    with pytest.raises(LookupError):
        ledger.append(conn, "INC-NO-EXISTE", "artifact_added", {})


def test_app_role_can_append(conn):
    conn.execute(sa.text("SET LOCAL ROLE vigil_app"))
    ledger.append(conn, CASE_ID, "artifact_added", {"artifact_id": "ART-1"})
    assert ledger.verify_chain(ledger.entries(conn, CASE_ID)) == []


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE ledger_entry SET entry_type = 'x'",
        "DELETE FROM ledger_entry",
        "TRUNCATE ledger_entry",
        "DELETE FROM evidence",
    ],
)
def test_app_role_cannot_rewrite_history(conn, statement):
    ledger.append(conn, CASE_ID, "artifact_added", {"artifact_id": "ART-1"})
    conn.execute(sa.text("SET LOCAL ROLE vigil_app"))
    with pytest.raises(ProgrammingError, match="permission denied"):
        conn.execute(sa.text(statement))
