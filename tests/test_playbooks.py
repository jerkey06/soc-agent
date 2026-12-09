"""Validación del intérprete y ejecución de un caso defensivo sintético."""

import pytest
from pydantic import ValidationError

from vigil_investigate.app.cases import execute_playbook
from vigil_investigate.core import states
from vigil_investigate.core.playbook_runner import _result_gap
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.playbooks.conditions import parse_condition
from vigil_investigate.playbooks.schema import FactRef, StepSelection, load_playbook
from vigil_investigate.tools.contract import ToolResult

CASE = "INC-TEST-1"
DEFINITION = """
id: review-auth-events
version: 1
activation: {alert_category: authentication_failure}
required_data: [target.user]
steps:
  - id: review
    tool: logs.query
    args:
      user: {from_fact: target.user}
  - id: skip_if_empty
    tool: logs.query
    when: review.count > 0
  - id: check_host
    tool: logs.query
    required: false
    model_selectable: true
    args: {host: srv-demo}
escalate_if:
  - review.count > 0
  - asset.criticality == "high"
"""
FACTS = {
    "alert_category": "authentication_failure",
    "target": {"user": "ana"},
    "asset": {"criticality": "high"},
}


def test_restricted_conditions_use_only_explicit_scalar_values():
    assert parse_condition("review.count > 0").matches({"review": {"count": 1}})
    assert parse_condition('asset.criticality == "high"').matches(FACTS)
    assert not parse_condition('asset.criticality != "low"').matches({})
    assert not parse_condition("review.count >= 1").matches({"review": {"count": True}})
    assert parse_condition("review.status == null").matches({"review": {"status": None}})
    assert not parse_condition("review.status == null").matches({"review": {}})


@pytest.mark.parametrize(
    "expression",
    [
        "review.count > 0 or true",
        "review.count.__class__() == 1",
        'review.["count"] == 1',
        "review.count > 1.5",
        "review.count > null",
    ],
)
def test_condition_rejects_python_and_unsupported_literals(expression):
    with pytest.raises(ValueError):
        parse_condition(expression)


@pytest.mark.parametrize(
    "definition",
    [
        "!!python/object:builtins.str {}",
        "x: &x [*x]",
        "id: uno\nid: dos",
        DEFINITION.replace("tool: logs.query", "tool: shell.run", 1),
        DEFINITION.replace("id: check_host", "id: review"),
        DEFINITION.replace("required: false", "required: true"),
        DEFINITION.replace("required: false", "required: false\n    requires_records: true"),
        "a: " + "[" * 21 + "]" * 21,
    ],
)
def test_yaml_rejects_invalid_definitions(definition):
    with pytest.raises(ValueError):
        load_playbook(definition)


def test_typed_fact_binding_and_model_selection():
    step = load_playbook(DEFINITION).steps[0]
    assert step.args["user"] == FactRef(from_fact="target.user")
    with pytest.raises(ValidationError):
        StepSelection.model_validate({"step_ids": ["check_host"], "args": {"host": "otro"}})


@pytest.mark.parametrize("proposed", [("inventado",), ("review",), ("check_host", "check_host")])
def test_rejects_model_steps_before_opening_transaction(proposed, tmp_path):
    with pytest.raises(ValueError, match="no permitidos"):
        execute_playbook(
            None,
            ArtifactStore(tmp_path),
            CASE,
            DEFINITION,
            FACTS,
            StepSelection(step_ids=proposed),
        )


def test_runs_fixed_steps_and_approved_selection_with_evidence(conn, tmp_path):
    result = execute_playbook(
        conn,
        ArtifactStore(tmp_path),
        CASE,
        DEFINITION,
        FACTS | {"review": {"count": 9}},
        StepSelection(step_ids=("check_host",)),
    )
    assert result.state == "RECOLECTANDO"
    assert result.escalation_reasons == ['asset.criticality == "high"']
    assert result.missing_data == []
    case = states.get(conn, CASE)
    assert (case.playbook_id, case.playbook_version) == ("review-auth-events", 1)
    entries = ledger.entries(conn, CASE)
    steps = [entry.content for entry in entries if entry.entry_type == "playbook_step"]
    assert [(step["step_id"], step["status"]) for step in steps] == [
        ("review", "no_results"),
        ("skip_if_empty", "skipped"),
        ("check_host", "no_results"),
    ]
    assert steps[0]["evidence_ids"] and steps[2]["evidence_ids"]
    assert ledger.verify_chain(entries) == []


@pytest.mark.parametrize(
    "facts", [{"alert_category": "authentication_failure"}, FACTS | {"target": {"user": " "}}]
)
def test_pauses_missing_required_data_without_running_tools(conn, tmp_path, facts):
    result = execute_playbook(
        conn,
        ArtifactStore(tmp_path),
        CASE,
        DEFINITION,
        facts,
    )
    assert result.state == "ESPERANDO_ANALISTA"
    assert result.missing_data == ["target.user"] and result.confidence_cap == "low"
    (gap,) = result.telemetry_gaps
    assert gap.kind == "missing_input" and gap.fields == ["target.user"]
    chain = ledger.entries(conn, CASE)
    (audit,) = [entry.content for entry in chain if entry.entry_type == "telemetry_gap"]
    assert audit["fields"] == ["target.user"] and audit["confidence_cap"] == "low"
    assert not any(entry.entry_type.startswith("tool_") for entry in chain)
    assert ledger.verify_chain(chain) == []
    with pytest.raises(states.TransitionError):
        execute_playbook(conn, ArtifactStore(tmp_path), CASE, DEFINITION, FACTS)


@pytest.mark.parametrize(
    ("status", "kind"), [("unavailable", "step_unavailable"), ("partial", "partial_result")]
)
def test_required_tool_limitations_include_traceable_run(status, kind):
    step = load_playbook(DEFINITION).steps[0]
    run = ToolResult(status=status, tool_run_id="TR-1", evidence_ids=[], summary={}, limitations=[])
    gap = _result_gap(step, run)
    assert gap is not None and gap.kind == kind and gap.tool_run_id == "TR-1"
