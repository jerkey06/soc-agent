"""Reglas de clasificación, confianza y severidad con datos sintéticos."""

import hashlib
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from pydantic import ValidationError

from vigil_investigate.app.cases import assess_case, execute_playbook
from vigil_investigate.core import states
from vigil_investigate.core.assessment import Telemetry, evaluate
from vigil_investigate.domain.assessment import AssessmentFacts, ObservedImpact
from vigil_investigate.domain.models import InvestigationState as State
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import evidence, tool_run

CASE = "INC-TEST-1"
CURRENT = Telemetry(seq=7, blocked=False, cap=None, limitations=())
PLAYBOOK = """
id: auth-review
version: 1
required_data: [account]
steps:
  - id: auth_events
    tool: logs.query
"""
SOURCE = {"events": [{"parser": "linux_auth@1", "host": "srv"}]}
CITED = {"EV-A": SOURCE, "EV-B": SOURCE}


@pytest.mark.parametrize(
    ("signals", "label", "rule"),
    [
        (
            {"activity_observed": ("EV-A",), "unauthorized": ("EV-B",)},
            "true_positive",
            "unauthorized_activity",
        ),
        (
            {"activity_observed": ("EV-A",), "authorized": ("EV-B",)},
            "benign_true_positive",
            "authorized_activity",
        ),
        ({"activity_refuted": ("EV-A",)}, "false_positive", "activity_refuted"),
        ({"activity_observed": ("EV-A",)}, "inconclusive", "insufficient_evidence"),
        ({}, "inconclusive", "insufficient_evidence"),
        (
            {"activity_observed": ("EV-A",), "activity_refuted": ("EV-B",)},
            "inconclusive",
            "contradictory",
        ),
        (
            {"activity_observed": ("EV-A",), "authorized": ("EV-A",), "unauthorized": ("EV-B",)},
            "inconclusive",
            "contradictory",
        ),
    ],
)
def test_classification_rules(signals, label, rule):
    result = evaluate(AssessmentFacts(**signals), CURRENT, CITED)
    assert result.classification == label and result.rule == rule
    assert result.confidence == ("low" if label == "inconclusive" else "medium")
    assert result.severity is None and len(result.limitations) == 2


def test_corroboration_deduplicates_origin_and_uses_telemetry_cap():
    facts = AssessmentFacts(activity_observed=("EV-A", "EV-B"), unauthorized=("EV-A", "EV-B"))
    duplicate = {"events": [{"parser": "linux_auth@2", "host": "SRV"}]}
    assert evaluate(facts, CURRENT, CITED | {"EV-B": duplicate}).confidence == "medium"

    independent = {"events": [{"parser": "windows_security@1", "host": "SRV"}]}
    cited = CITED | {"EV-B": independent}
    assert evaluate(facts, CURRENT, cited).confidence == "high"
    partial = Telemetry(seq=8, blocked=False, cap="low", limitations=("logs parciales",))
    result = evaluate(facts, partial, cited)
    assert result.classification == "true_positive" and result.confidence == "low"
    assert "logs parciales" in result.limitations

    result = evaluate(facts, Telemetry(), cited)
    assert result.classification == "inconclusive" and result.confidence == "low"


@pytest.mark.parametrize(
    ("impact", "criticality", "severity"),
    [
        ("none", "critical", "low"),
        ("limited", "medium", "medium"),
        ("material", "medium", "high"),
        ("severe", "high", "critical"),
        ("limited", None, None),
        (None, "high", None),
    ],
)
def test_severity_is_matrix_of_evidenced_observed_impact_and_asset(impact, criticality, severity):
    facts = AssessmentFacts(
        observed_impact=ObservedImpact(level=impact, evidence_ids=("EV-A",)) if impact else None,
        asset_criticality=criticality,
    )
    result = evaluate(facts, CURRENT, CITED)
    assert result.severity == severity
    if severity is None:
        assert any("Severidad sin determinar" in item for item in result.limitations)


def test_impact_requires_evidence():
    with pytest.raises(ValidationError):
        ObservedImpact(level="severe", evidence_ids=())


def _evidence(conn, case, item, content=SOURCE):
    now = datetime.now(UTC)
    run_id = f"TR-{item}"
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
            id=item,
            investigation_id=case,
            tool_run_id=run_id,
            kind="logs.query.output",
            content=content,
            sha256=hashlib.sha256(ledger.canonical_json(content)).hexdigest(),
            created_at=now,
        )
    )


def test_assessment_persists_conclusion_and_ledger_references(conn, tmp_path):
    _evidence(conn, CASE, "EV-A")
    _evidence(conn, CASE, "EV-B")
    execute_playbook(conn, ArtifactStore(tmp_path), CASE, PLAYBOOK, {"account": "sintetica"})
    facts = AssessmentFacts(
        activity_observed=("EV-A",),
        authorized=("EV-B",),
        observed_impact=ObservedImpact(level="none", evidence_ids=("EV-A",)),
        asset_criticality="high",
    )
    result = assess_case(conn, CASE, facts)
    case = states.get(conn, CASE)
    assert case.state == "ANALIZADA"
    assert (case.classification, case.confidence, case.severity) == (
        "benign_true_positive",
        "medium",
        "low",
    )
    entries = ledger.entries(conn, CASE)
    decision = entries[-2]
    assert decision.entry_type == "case_assessment"
    assert decision.content["facts"]["authorized"] == ["EV-B"]
    assert decision.content["evidence_ids"] == ["EV-A", "EV-B"]
    assert result.telemetry_ledger_seq == next(
        e.seq for e in entries if e.entry_type == "playbook_finished"
    )
    assert ledger.verify_chain(entries) == []


def test_blocking_gap_requires_analyst_and_remains_inconclusive(conn, tmp_path):
    _evidence(conn, CASE, "EV-A")
    execute_playbook(conn, ArtifactStore(tmp_path), CASE, PLAYBOOK, {})
    facts = AssessmentFacts(activity_observed=("EV-A",), unauthorized=("EV-A",))
    with pytest.raises(states.TransitionError, match="requiere un analista"):
        assess_case(conn, CASE, facts)

    result = assess_case(conn, CASE, facts, analyst="ana")
    assert result.classification == "inconclusive" and result.confidence == "low"
    assert "Faltan datos requeridos por el playbook" in result.limitations
    entries = ledger.entries(conn, CASE)
    assert entries[-2].content["analyst"] == "ana"
    assert entries[-1].content["by"] == "ana"


def test_rejects_foreign_evidence_before_state_change(conn, tmp_path):
    other = states.create(conn)
    _evidence(conn, other.id, "EV-OTHER")
    execute_playbook(conn, ArtifactStore(tmp_path), CASE, PLAYBOOK, {"account": "sintetica"})
    with pytest.raises(ValueError, match="EV-OTHER"):
        assess_case(conn, CASE, AssessmentFacts(activity_refuted=("EV-OTHER",)))
    assert states.get(conn, CASE).state == "RECOLECTANDO"
    assert all(entry.entry_type != "case_assessment" for entry in ledger.entries(conn, CASE))


def test_reopened_case_requires_current_telemetry(conn, tmp_path):
    _evidence(conn, CASE, "EV-A")
    execute_playbook(conn, ArtifactStore(tmp_path), CASE, PLAYBOOK, {"account": "sintetica"})
    facts = AssessmentFacts(activity_refuted=("EV-A",))
    assert assess_case(conn, CASE, facts).classification == "false_positive"
    states.transition(conn, CASE, State.EN_REVISION)
    states.transition(conn, CASE, State.RECOLECTANDO, analyst="ana")
    result = assess_case(conn, CASE, facts)
    assert result.classification == "inconclusive"
    assert result.telemetry_ledger_seq is None
