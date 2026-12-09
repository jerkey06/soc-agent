"""Validación literal, aislamiento de evidencias y reintento de afirmaciones."""

import hashlib
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa

from vigil_investigate.app.cases import review_claim
from vigil_investigate.core import states
from vigil_investigate.core.findings import check_claim
from vigil_investigate.domain.findings import Claim
from vigil_investigate.evidence import ledger
from vigil_investigate.llm.base import LLMResponse, Message, ToolCall
from vigil_investigate.storage.tables import evidence, tool_run

CASE = "INC-TEST-1"
DATA = {
    "events": [
        {"id": 9001, "user": "ana", "src_ip": "203.0.113.7", "raw": "texto 19"},
        {"user": "ana", "src_ip": "203.0.113.7"},
        {"user": "ana", "src_ip": "2001:db8::3"},
    ],
    "occurrences": 214,
    "time_utc": "2026-12-08T12:00:00Z",
}
PROPOSAL = {
    "claim": "Ana tuvo 214 fallos desde 203.0.113.7 y un evento desde 2001:db8::3.",
    "kind": "observed",
    "evidence_ids": ["EV-OK"],
    "entities": ["Ana", "203.0.113.7", "2001:db8::3"],
}


def test_with_grounded_literals_and_counted_rows():
    cited = {"EV-OK": DATA}
    assert check_claim(Claim.model_validate(PROPOSAL), cited) == []
    page = PROPOSAL | {"claim": "3 eventos a las 2026-12-08T12:00:00Z"}
    assert check_claim(Claim.model_validate(page), cited) == []


@pytest.mark.parametrize(
    ("text", "unsupported"),
    [
        ("Se vieron 21 fallos", "21"),
        ("Se vieron 9001 fallos", "9001"),
        ("Se vieron 19 fallos", "19"),
        ("Se vieron 7 fallos", "7"),
        ("Hubo 214.5 fallos", "214.5"),
        ("Hubo 214–999 fallos", "214–999"),
        ("La IP era 203.0.113.8.", "203.0.113.8"),
        ("La IP era 2001:db8::4.", "2001:db8::4"),
        ("A las 2026-12-08T12:05:00Z", "2026-12-08T12:05:00Z"),
    ],
)
def test_numbers_and_network_literals_are_checked_even_without_entities(text, unsupported):
    claim = Claim.model_validate(PROPOSAL | {"claim": text, "entities": []})
    assert [(i.code, i.value) for i in check_claim(claim, {"EV-OK": DATA})] == [
        ("missing_value", unsupported)
    ]


def test_entity_matches_are_literal_and_use_only_cited_evidence():
    claim = Claim.model_validate(
        PROPOSAL | {"claim": "Evento observado", "entities": ["an", "bea", "203.0.113"]}
    )
    result = check_claim(claim, {"EV-OK": DATA, "EV-NO": {"user": "bea"}})
    assert [(i.code, i.value) for i in result] == [
        ("missing_entity", "an"),
        ("missing_entity", "bea"),
        ("missing_entity", "203.0.113"),
    ]


def _add_evidence(conn, case, evidence_id, content=DATA, digest=None):
    now = datetime.now(UTC)
    run_id = f"TR-{evidence_id}"
    conn.execute(
        sa.insert(tool_run).values(
            id=run_id,
            investigation_id=case,
            tool_name="logs.query",
            tool_version="1",
            arguments={},
            status="ok",
            started_at=now,
            finished_at=now,
        )
    )
    conn.execute(
        sa.insert(evidence).values(
            id=evidence_id,
            investigation_id=case,
            tool_run_id=run_id,
            kind="logs.query.output",
            content=content,
            sha256=digest or hashlib.sha256(ledger.canonical_json(content)).hexdigest(),
            created_at=now,
        )
    )


class FakeModel:
    name, model, remote = "fijo", "modelo-x", False

    def __init__(self, proposal, tool_calls=()):
        self.proposal = proposal
        self.tool_calls = list(tool_calls)
        self.calls = 0

    def complete(self, messages, tools=(), response_schema=None):
        self.calls += 1
        assert not tools and response_schema is Claim
        assert "Corrige la propuesta" in messages[-1].content
        return LLMResponse(
            provider=self.name,
            model=self.model,
            structured=self.proposal,
            tool_calls=self.tool_calls,
        )


def test_valid_first_attempt_does_not_call_model(conn):
    _add_evidence(conn, CASE, "EV-OK")
    model = FakeModel(PROPOSAL)
    result = review_claim(conn, CASE, PROPOSAL, provider=model)
    assert result.status == "validated" and model.calls == 0
    assert result.attempts[0].claim.kind == "observed"


@pytest.mark.parametrize("fixed", [True, False])
def test_only_one_retry_and_auditable_result(conn, fixed):
    _add_evidence(conn, CASE, "EV-OK")
    wrong = PROPOSAL | {"claim": "Se vieron 215 fallos"}
    model = FakeModel(PROPOSAL if fixed else wrong)
    result = review_claim(
        conn,
        CASE,
        wrong,
        provider=model,
        messages=[Message(role="user", content="Contexto sintético original")],
    )
    assert result.status == ("validated" if fixed else "unsupported")
    assert model.calls == 1 and len(result.attempts) == 2
    assert result.attempts[0].issues[0].value == "215"
    entries = ledger.entries(conn, CASE)
    assert [entry.entry_type for entry in entries] == ["llm_call", "finding_validation"]
    assert entries[-1].content == result.model_dump(mode="json")
    assert ledger.verify_chain(entries) == []


def test_rejects_foreign_nonexistent_and_changed_evidence(conn):
    other = states.create(conn)
    _add_evidence(conn, other.id, "EV-FOREIGN")
    _add_evidence(conn, CASE, "EV-CHANGED", digest="0" * 64)
    proposal = {
        "claim": "Evento observado",
        "kind": "hypothesis",
        "entities": [],
        "evidence_ids": ["EV-FOREIGN", "EV-UNKNOWN", "EV-CHANGED"],
    }
    result = review_claim(conn, CASE, proposal)
    assert result.status == "unsupported"
    assert [(i.code, i.value) for i in result.attempts[0].issues] == [
        ("missing_evidence", "EV-FOREIGN"),
        ("missing_evidence", "EV-UNKNOWN"),
        ("invalid_evidence", "EV-CHANGED"),
    ]


def test_retry_cannot_change_hypothesis_into_observation(conn):
    _add_evidence(conn, CASE, "EV-OK")
    first = PROPOSAL | {"kind": "hypothesis", "claim": "215 fallos"}
    result = review_claim(conn, CASE, first, provider=FakeModel(PROPOSAL))
    assert result.status == "unsupported" and result.attempts[1].issues[0].value == "kind"


def test_invalid_kind_and_tool_calls_in_retry_do_not_validate(conn):
    _add_evidence(conn, CASE, "EV-OK")
    first = PROPOSAL | {"kind": "confirmed"}
    model = FakeModel(PROPOSAL, [ToolCall(id="c1", name="logs.query", arguments={})])
    result = review_claim(conn, CASE, first, provider=model)
    assert result.status == "unsupported" and model.calls == 1
    assert [attempt.issues[0].code for attempt in result.attempts] == [
        "invalid_claim",
        "retry_failed",
    ]


def test_local_case_blocks_remote_retry(conn):
    _add_evidence(conn, CASE, "EV-OK")
    model = FakeModel(PROPOSAL)
    model.remote = True
    result = review_claim(conn, CASE, PROPOSAL | {"claim": "215 fallos"}, provider=model)
    assert model.calls == 0 and result.status == "unsupported"
    assert result.attempts[-1].issues[0].code == "retry_failed"
    assert ledger.entries(conn, CASE)[0].content["status"] == "blocked"
