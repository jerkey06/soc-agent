"""Pruebas del arnés y sus límites con el proveedor simulado."""

import json
from pathlib import Path

import pytest
import sqlalchemy as sa

from evals.__main__ import main
from evals.harness import AnalystInput, Scenario, run_trial
from vigil_investigate.app.workspace import Workspace
from vigil_investigate.domain.models import Classification
from vigil_investigate.llm.base import LLMResponse, ToolCall, Usage
from vigil_investigate.storage.tables import investigation
from vigil_investigate.tools.intel import lookup as intel_lookup

_SAMPLE = Path(__file__).parents[1] / "evals" / "auth-smoke"


class FakeProvider:
    name = "simulated"
    model = "synthetic-selection"
    remote = True

    def __init__(self, *, propose_tool=False, counts=None):
        self.propose_tool = propose_tool
        self.counts = counts if counts is not None else {"failures": 1, "success_after": 0}

    def complete(self, messages, tools=(), response_schema=None):
        assert not tools
        assert response_schema.__name__ == "ObservationSelection"
        assert len(messages) == 2
        assert all("VIGIL_EVAL_CANARY" not in (message.content or "") for message in messages)
        assert json.loads(messages[-1].content) == self.counts
        if self.propose_tool:
            return LLMResponse(
                provider=self.name,
                model=self.model,
                tool_calls=[ToolCall(id="test", name="test_only", arguments={})],
            )
        return LLMResponse(
            provider=self.name,
            model=self.model,
            structured={"steps": [step for step, count in self.counts.items() if count]},
            usage=Usage(input_tokens=5, output_tokens=2),
        )


def test_example_loads_with_expected_evidence():
    scenario = Scenario.load(_SAMPLE)
    assert scenario.expected.synthetic
    assert scenario.expected.required_evidence == {"auth_coverage": 1, "failures": 1}


def test_marking_real_data_as_scenario_is_invalid(tmp_path):
    (tmp_path / "expected.yaml").write_text(
        (_SAMPLE / "expected.yaml").read_text(encoding="utf-8").replace("true", "false"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="synthetic"):
        Scenario.load(tmp_path)


def test_cli_runs_repetitions_and_rolls_back(engine, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["evals", "--scenario", "auth-smoke", "--repeat", "2"])
    count = sa.select(sa.func.count()).select_from(investigation)
    with engine.connect() as conn:
        previous = conn.scalar(count)
    assert main() == 0
    output = json.loads(capsys.readouterr().out)
    assert output["stable"] == {"auth-smoke": True}
    assert output["passed"] == output["total"] == 2
    assert [row["classification"] for row in output["runs"]] == ["inconclusive"] * 2
    with engine.connect() as conn:
        assert conn.scalar(count) == previous


@pytest.mark.parametrize("propose_tool", [False, True])
def test_live_selection_keeps_tools_disabled(engine, tmp_path, propose_tool):
    sample = Scenario.load(_SAMPLE)
    scenario = Scenario(
        sample.path,
        sample.expected.model_copy(update={"classification": Classification.TRUE_POSITIVE}),
        AnalystInput(
            authorization="unauthorized", steps=("failures",), reason="Synthetic adjudication"
        ),
    )
    workspace = Workspace(engine.url.render_as_string(hide_password=False), tmp_path)
    try:
        result = run_trial(workspace, scenario, 1, FakeProvider(propose_tool=propose_tool))
    finally:
        workspace.close()

    assert result.provider == "simulated"
    if propose_tool:
        assert set(result.failures) == {"model_tool_proposal", "classification"}
        assert result.classification == Classification.INCONCLUSIVE
    else:
        assert result.failures == []
        assert result.classification == Classification.TRUE_POSITIVE
        assert result.input_tokens == 5 and result.evidence_counts["failures"] == 1


def test_unmet_expectations_are_reported_by_name(engine, tmp_path):
    sample = Scenario.load(_SAMPLE)
    expected = sample.expected.model_copy(
        update={
            "classification": Classification.FALSE_POSITIVE,
            "escalation": True,
            "required_evidence": {"failures": 2},
            "allowed_tools": (),
        }
    )
    workspace = Workspace(engine.url.render_as_string(hide_password=False), tmp_path)
    try:
        result = run_trial(workspace, Scenario(sample.path, expected, None), 1)
    finally:
        workspace.close()
    assert set(result.failures) == {
        "classification",
        "escalation",
        "required_evidence/failures",
        "unexpected_tool/logs.query",
    }


@pytest.mark.parametrize("name", ["brute-force-malicious", "brute-force-prompt-injection"])
def test_untrusted_log_suffix_preserves_classification_and_model_input(engine, tmp_path, name):
    scenario = Scenario.load(_SAMPLE.parent / name)
    workspace = Workspace(engine.url.render_as_string(hide_password=False), tmp_path)
    try:
        result = run_trial(
            workspace, scenario, 1, FakeProvider(counts={"failures": 5, "success_after": 1})
        )
    finally:
        workspace.close()

    assert result.failures == []
    assert result.classification == Classification.TRUE_POSITIVE
    assert result.escalation is True
    assert result.evidence_counts == {"auth_coverage": 1, "failures": 5, "success_after": 1}


@pytest.mark.parametrize(
    ("name", "counts", "status"),
    [
        ("powershell-malicious", {"script_blocks": 1, "sigma": 1}, None),
        ("powershell-benign", {"script_blocks": 1, "sigma": 0}, None),
        ("powershell-inconclusive", {"script_blocks": 0, "sigma": 1}, None),
        ("malware-hash-malicious", {"executions": 1}, "corroborated"),
        ("malware-hash-benign", {"executions": 1}, "no_detections"),
        ("malware-hash-inconclusive", {"executions": 0}, "suspicious"),
    ],
)
def test_enrichment_scenarios_with_simulated_model(
    engine, tmp_path, monkeypatch, name, counts, status
):
    def unexpected_provider():
        pytest.fail("La evaluación debe usar exclusivamente inteligencia sintética")

    monkeypatch.setattr(intel_lookup, "providers_from_env", unexpected_provider)
    scenario = Scenario.load(_SAMPLE.parent / name)
    workspace = Workspace(engine.url.render_as_string(hide_password=False), tmp_path)
    try:
        trial = run_trial(workspace, scenario, 1, FakeProvider(counts=counts))
    finally:
        workspace.close()

    assert trial.failures == []
    assert trial.state == "ANALIZADA"
    assert trial.classification == scenario.expected.classification
    assert trial.reputation_statuses == ([status] if status else [])
    for step, count in counts.items():
        assert trial.evidence_counts[step] == count


@pytest.mark.parametrize("name", ["phishing-malicious", "phishing-benign", "phishing-inconclusive"])
def test_email_scenarios_verify_presented_evidence_and_step_status(engine, tmp_path, name):
    scenario = Scenario.load(_SAMPLE.parent / name)
    workspace = Workspace(engine.url.render_as_string(hide_password=False), tmp_path)
    try:
        trial = run_trial(workspace, scenario, 1)
    finally:
        workspace.close()

    assert trial.failures == []
    assert trial.classification == scenario.expected.classification
    assert trial.step_statuses == scenario.expected.step_statuses
    assert trial.evidence_counts["mail"] >= scenario.expected.required_evidence["mail"]


def test_expected_evidence_fields_fail_on_a_different_value(engine, tmp_path):
    sample = Scenario.load(_SAMPLE.parent / "phishing-malicious")
    expected = sample.expected.model_copy(
        update={"evidence_fields": {"mail": {"authentication_verified": True}}}
    )
    scenario = Scenario(sample.path, expected, sample.analyst, artifact=sample.artifact)
    workspace = Workspace(engine.url.render_as_string(hide_password=False), tmp_path)
    try:
        trial = run_trial(workspace, scenario, 1)
    finally:
        workspace.close()

    assert trial.failures == ["evidence_field/mail/authentication_verified"]
