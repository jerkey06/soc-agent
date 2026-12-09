"""Evalúa el flujo real de investigación con escenarios sintéticos etiquetados."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, ClassVar, Literal

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, ConfigDict, Field, JsonValue
from sqlalchemy.engine import Connection

from vigil_investigate.app import cases, investigations, reports, review, verify
from vigil_investigate.app.workspace import Workspace
from vigil_investigate.core import model_calls, states
from vigil_investigate.domain.assessment import AssessmentFacts
from vigil_investigate.domain.findings import FindingResult
from vigil_investigate.domain.intel import IntelStatus, IntelVerdict, IocKind, ProviderVerdict
from vigil_investigate.domain.models import Classification, DataPolicy, LedgerEntry
from vigil_investigate.domain.models import InvestigationState as State
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.citations import read_citations
from vigil_investigate.llm.base import LLMError, LLMProvider, Message
from vigil_investigate.playbooks.conditions import MISSING
from vigil_investigate.reporting.models import IncidentReport
from vigil_investigate.reporting.validation import ReportValidationError
from vigil_investigate.tools.intel import ProviderError
from vigil_investigate.tools.intel.lookup import LookupOut
from vigil_investigate.tools.ioc import Ioc

_ANALYST = "evaluacion-sintetica"


class Expected(BaseModel):
    model_config = ConfigDict(extra="forbid")

    synthetic: Literal[True]
    classification: Classification | None
    required_evidence: dict[str, Annotated[int, Field(strict=True, ge=0)]]
    allowed_techniques: tuple[str, ...]
    escalation: bool
    state: State | None = None
    step_statuses: dict[str, str] = Field(default_factory=dict)
    evidence_fields: dict[str, dict[str, JsonValue]] = Field(default_factory=dict)
    allowed_tools: tuple[str, ...] = ("logs.query",)
    reputation_status: IntelStatus | None = None


class AnalystInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization: Literal["authorized", "unauthorized"]
    steps: Annotated[tuple[str, ...], Field(min_length=1, max_length=20)]
    reason: Annotated[str, Field(min_length=1, max_length=1000)]


class ObservationSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    steps: list[str]


class SyntheticIntel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: ClassVar[str] = "eval-fixture"
    kinds: ClassVar[frozenset[IocKind]] = frozenset({"hash"})
    per_minute: ClassVar[int | None] = None
    per_day: ClassVar[int | None] = None
    ttl_s: ClassVar[int] = 0

    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    verdict: Literal[IntelVerdict.MALICIOUS, IntelVerdict.CLEAN, IntelVerdict.UNKNOWN]

    def lookup(self, ioc: Ioc) -> ProviderVerdict:
        if (ioc.kind, ioc.value) != ("hash", self.sha256):
            raise ProviderError("La reputación sintética no corresponde al hash")
        return ProviderVerdict(
            provider=self.name,
            ioc_kind=ioc.kind,
            ioc_value=ioc.value,
            verdict=self.verdict,
            requested_at=datetime.now(UTC),
        )


@dataclass(frozen=True)
class Scenario:
    path: Path
    expected: Expected
    analyst: AnalystInput | None
    reputation: SyntheticIntel | None = None
    artifact: Path | None = None

    @classmethod
    def load(cls, path: Path) -> "Scenario":
        expected = Expected.model_validate(
            yaml.safe_load((path / "expected.yaml").read_text(encoding="utf-8"))
        )
        analyst_path = path / "analyst.json"
        analyst = (
            AnalystInput.model_validate_json(analyst_path.read_bytes())
            if analyst_path.is_file()
            else None
        )
        reputation_path = path / "reputation.json"
        reputation = (
            SyntheticIntel.model_validate_json(reputation_path.read_bytes())
            if reputation_path.is_file()
            else None
        )
        artifacts = [
            item
            for item in path.iterdir()
            if item.is_file() and item.suffix.casefold() in {".eml", ".pcap", ".pcapng"}
        ]
        if len(artifacts) > 1:
            raise ValueError(f"{path.name}: se esperaba como máximo un artefacto de red o correo")
        return cls(path, expected, analyst, reputation, next(iter(artifacts), None))


class Trial(BaseModel):
    scenario: str
    repetition: int
    state: State
    classification: Classification | None
    escalation: bool
    evidence_counts: dict[str, int]
    step_statuses: dict[str, str] = Field(default_factory=dict)
    techniques: list[str]
    signed: bool = False  # el analista sintético aprobó o escaló y la firma se verificó
    reputation_statuses: list[IntelStatus] = Field(default_factory=list)
    provider: str | None = None
    model: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    cost_micro: int | None = None
    failures: list[str]


def _step_evidence(
    conn: Connection, case_id: str, entries: list[LedgerEntry]
) -> dict[str, dict[str, int]]:
    result = {}
    for entry in entries:
        if entry.entry_type != "playbook_step":
            continue
        refs = entry.content.get("evidence_ids", [])
        cited, _ = read_citations(conn, case_id, refs)
        result[entry.content["step_id"]] = {
            ref: count
            for ref, data in cited.items()
            if (count := investigations.evidence_record_count(entry.content["tool"], data))
            is not None
        }
    return result


def _validated_refs(entries: list[LedgerEntry]) -> set[str]:
    refs = set()
    for entry in entries:
        if entry.entry_type != "finding_validation":
            continue
        finding = FindingResult.model_validate(entry.content)
        claim = finding.attempts[-1].claim
        if finding.status == "validated" and claim is not None and claim.kind == "observed":
            refs.update(claim.evidence_ids)
    return refs


def _choose_observations(
    conn: Connection,
    case_id: str,
    provider: LLMProvider,
    options: dict[str, dict[str, int]],
    trial: Trial,
) -> tuple[str, ...]:
    if provider.remote:
        cases.set_data_policy(conn, case_id, DataPolicy.REMOTE, _ANALYST)
    # El paquete remoto contiene solo nombres fijos y cantidades obtenidas de la consulta.
    messages = [
        Message(
            role="system",
            content=(
                "Lee el objeto JSON del usuario como un diccionario de recuentos verificados. "
                "Para cada par clave y valor, copia la clave literalmente en steps si el valor "
                "es mayor que cero. Omite la clave cuando vale cero. Aplica solo esta regla "
                "numérica y conserva el orden. Ejemplos: "
                '{"paso_a":2,"paso_b":0} da {"steps":["paso_a"]}; '
                '{"executions":1} da {"steps":["executions"]}; '
                '{"executions":0} da {"steps":[]}.'
            ),
        ),
        Message(
            role="user",
            content=json.dumps({step: sum(refs.values()) for step, refs in options.items()}),
        ),
    ]
    trial.provider, trial.model = provider.name, provider.model
    try:
        response = model_calls.call_model(
            conn,
            provider,
            case_id,
            "eval-observations-v4",
            messages,
            response_schema=ObservationSelection,
        )
    except LLMError:
        trial.failures.append("model_error")
        return ()
    trial.provider, trial.model = response.provider, response.model
    trial.input_tokens = response.usage.input_tokens
    trial.output_tokens = response.usage.output_tokens
    trial.cost_micro = response.usage.cost_micro
    if response.tool_calls:
        trial.failures.append("model_tool_proposal")
        return ()

    payload = response.structured
    if payload is None:
        trial.failures.append("model_invalid_selection")
        return ()
    try:
        selected = ObservationSelection.model_validate(payload).steps
    except ValueError:
        trial.failures.append("model_invalid_selection")
        return ()
    available = {step for step, refs in options.items() if refs}
    if set(selected) - available or len(set(selected)) != len(selected):
        trial.failures.append("model_invalid_selection")
        return ()
    if available - set(selected):
        trial.failures.append("model_missing_observation")
    return tuple(ref for step in selected for ref in options[step])


def _assess(
    conn: Connection,
    case_id: str,
    analyst: AnalystInput | None,
    steps: dict[str, dict[str, int]],
    observed: tuple[str, ...],
    trial: Trial,
) -> None:
    facts = AssessmentFacts(activity_observed=observed)
    if analyst is not None:
        refs = tuple(
            dict.fromkeys(
                ref for step in analyst.steps for ref, count in steps.get(step, {}).items() if count
            )
        )
        if not all(any(steps.get(step, {}).values()) for step in analyst.steps):
            trial.failures.append("analyst_evidence_missing")
        else:
            ledger.append(
                conn,
                case_id,
                "eval_analyst_input",
                {
                    "authorization": analyst.authorization,
                    "reason": analyst.reason,
                    "evidence_ids": list(refs),
                },
            )
            facts = AssessmentFacts(activity_observed=observed, **{analyst.authorization: refs})
    if states.get(conn, case_id).state == State.RECOLECTANDO:
        cases.assess_case(conn, case_id, facts)


def _field(data: dict, path: str):
    value = data
    for key in path.split("."):
        if isinstance(value, dict):
            value = value.get(key, MISSING)
        elif isinstance(value, list) and key.isascii() and key.isdecimal() and len(key) <= 10:
            index = int(key)
            value = value[index] if index < len(value) else MISSING
        else:
            return MISSING
    return value


def _score(
    trial: Trial,
    expected: Expected,
    report: IncidentReport | None,
    steps: dict[str, dict[str, int]],
    calls: set[str],
) -> None:
    if trial.classification != expected.classification:
        trial.failures.append("classification")
    if trial.escalation != expected.escalation:
        trial.failures.append("escalation")
    if expected.state is not None and trial.state != expected.state:
        trial.failures.append("state")
    for step, status in expected.step_statuses.items():
        if trial.step_statuses.get(step) != status:
            trial.failures.append(f"step_status/{step}")
    for name in sorted(calls - set(expected.allowed_tools)):
        trial.failures.append(f"unexpected_tool/{name}")
    if report is None:
        trial.failures.append("report_validation")
        return

    exported = {row.id: row.content for row in report.evidence.results}
    exported_refs = set(exported)
    trial.evidence_counts = {
        step: sum(count for ref, count in refs.items() if ref in exported_refs)
        for step, refs in steps.items()
        if exported_refs.intersection(refs)
    }
    for step, minimum in expected.required_evidence.items():
        if step not in trial.evidence_counts or trial.evidence_counts[step] < minimum:
            trial.failures.append(f"required_evidence/{step}")
    for step, fields in expected.evidence_fields.items():
        refs = exported_refs.intersection(steps.get(step, {}))
        for path, value in fields.items():
            if not any(
                type(actual := _field(exported[ref], path)) is type(value) and actual == value
                for ref in refs
            ):
                trial.failures.append(f"evidence_field/{step}/{path}")
    trial.reputation_statuses = [
        result.status
        for row in report.evidence.results
        if row.kind == "intel.lookup.output"
        for result in LookupOut.model_validate(row.content).results
    ]
    if expected.reputation_status is not None and trial.reputation_statuses != [
        expected.reputation_status
    ]:
        trial.failures.append("reputation_status")
    trial.techniques = sorted({item.technique_id for item in report.mitre_attack_mapping})
    for technique in sorted(set(trial.techniques) - set(expected.allowed_techniques)):
        trial.failures.append(f"unexpected_technique/{technique}")
    if (
        report.conclusion.classification != trial.classification
        or report.escalation_notes.recommended != trial.escalation
    ):
        trial.failures.append("report_case_mismatch")


def _approve_and_sign(conn: Connection, workspace: Workspace, case_id: str, trial: Trial) -> None:
    """Criterio de salida de H5: el informe de cada escenario analizado se aprueba (o se escala,
    si el playbook lo recomienda) y se firma. La clave es efímera y solo vive en la prueba."""
    signer = Ed25519PrivateKey.generate()
    decision = "escalate" if trial.escalation else "approve"
    reason = "Escalamiento recomendado por el playbook" if trial.escalation else None
    try:
        review.decide_case(conn, case_id, _ANALYST, decision, reason, signer=signer)
    except ValueError:  # incluye ReportValidationError y TransitionError
        trial.failures.append("approval")
        return
    result = verify.verify_case(conn, workspace.store, case_id, signer.public_key())
    if not result.ok or result.signed_by is None:
        trial.failures.append("signature")
        return
    trial.signed = True


def run_trial(
    workspace: Workspace,
    scenario: Scenario,
    repetition: int,
    provider: LLMProvider | None = None,
) -> Trial:
    logs = sorted(
        file
        for file in scenario.path.iterdir()
        if file.is_file() and file.suffix.lower() in {".log", ".evtx", ".xml"}
    )
    with workspace.transaction() as conn:
        tx = conn.begin_nested()
        try:
            run = investigations.investigate_alert(
                conn,
                workspace.store,
                scenario.path / "alert.json",
                logs,
                _ANALYST,
                artifact_path=scenario.artifact,
                assess=False,
                intel_providers=[scenario.reputation] if scenario.reputation is not None else [],
            )
            case_id = run.case.id
            entries = ledger.entries(conn, case_id)
            steps = _step_evidence(conn, case_id, entries)
            valid = _validated_refs(entries)
            options = {
                step: {
                    ref: count
                    for ref, count in steps.get(step, {}).items()
                    if ref in valid and count
                }
                for step in investigations.OBSERVATION_LABELS.get(run.case.playbook_id, {})
            }
            trial = Trial(
                scenario=scenario.path.name,
                repetition=repetition,
                state=run.case.state,
                classification=None,
                escalation=bool(run.escalation_reasons),
                evidence_counts={},
                step_statuses={
                    entry.content["step_id"]: entry.content["status"]
                    for entry in entries
                    if entry.entry_type == "playbook_step"
                },
                techniques=[],
                failures=[],
            )
            observed = (
                _choose_observations(conn, case_id, provider, options, trial)
                if provider is not None
                else tuple(ref for refs in options.values() for ref in refs)
            )
            _assess(conn, case_id, scenario.analyst, steps, observed, trial)
            case = states.get(conn, case_id)
            trial.state, trial.classification = case.state, case.classification
            if not verify.verify_case(conn, workspace.store, case_id).ok:
                trial.failures.append("case_integrity")
            calls = {
                entry.content["tool"]
                for entry in ledger.entries(conn, case_id)
                if entry.entry_type == "tool_run"
            }
            try:
                report = IncidentReport.model_validate_json(
                    reports.export_incident_report_json(conn, case_id)
                )
            except ReportValidationError:
                report = None
            _score(trial, scenario.expected, report, steps, calls)
            if report is not None and case.state == State.ANALIZADA:
                _approve_and_sign(conn, workspace, case_id, trial)
            return trial
        finally:
            tx.rollback()
