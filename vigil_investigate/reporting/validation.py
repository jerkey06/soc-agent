"""Comprobaciones bloqueantes para el informe JSON."""

import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import ip_address
from itertools import pairwise
from operator import attrgetter
from urllib.parse import urlsplit

from pydantic import ValidationError

from vigil_investigate.core.findings import (
    check_claim,
    contains_entity,
    evidence_texts,
    literal_values,
)
from vigil_investigate.evidence import ledger
from vigil_investigate.reporting.chronology import timeline_warnings
from vigil_investigate.reporting.models import IncidentReport, Indicator, ReportWarning
from vigil_investigate.reporting.presentation import LABELS

_DOMAIN = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,63}"
_IOCS = re.compile(
    rf"https?://[^\s<>\"']+|[\w.+%-]+@{_DOMAIN}|(?<![\w./@-]){_DOMAIN}(?![\w-]|\.\w)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ReportIssue:
    code: str
    path: str
    detail: str


class ReportValidationError(ValueError):
    """El borrador no puede exportarse hasta corregir estos problemas."""

    def __init__(self, issues: list[ReportIssue]) -> None:
        self.issues = tuple(issues)
        details = "\n".join(f"- {item.path} ({item.code}) {item.detail}" for item in issues)
        super().__init__(f"El informe no supera las validaciones bloqueantes.\n{details}")


def _blanks(value: object, path: str) -> Iterator[ReportIssue]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _blanks(item, f"{path}.{key}" if path else key)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _blanks(item, f"{path}[{index}]")
    elif isinstance(value, str) and not value.strip():
        yield ReportIssue("blank_field", path, "Indica un valor o usa null si el campo lo admite")


def _ioc_literals(text: str) -> Iterator[str]:
    for match in _IOCS.finditer(text):
        token = match[0].rstrip(".,;:)]}")
        yield token if token.lower().startswith(("https://", "http://")) else token.casefold()


def _valid_indicator(indicator: Indicator) -> bool:
    value = indicator.value
    if indicator.kind == "ip":
        try:
            ip_address(value)
        except ValueError:
            return False
    elif indicator.kind == "domain":
        return re.fullmatch(_DOMAIN, value, re.IGNORECASE) is not None
    elif indicator.kind == "email":
        return re.fullmatch(rf"[\w.+%-]+@{_DOMAIN}", value, re.IGNORECASE) is not None
    elif indicator.kind == "url":
        try:
            url = urlsplit(value)
            return (
                url.scheme in {"http", "https"}
                and bool(url.hostname)
                and not any(char.isspace() for char in value)
            )
        except ValueError:
            return False
    elif indicator.kind == "hash":
        return len(value) in {32, 40, 64, 128} and re.fullmatch(r"[a-fA-F0-9]+", value) is not None
    return True


def _narrative(report: IncidentReport) -> Iterator[tuple[str, str]]:
    for name, value in report.executive_summary.model_dump().items():
        if name != "investigation_status" and isinstance(value, str):
            yield f"executive_summary.{name}", value
    yield "conclusion.summary", report.conclusion.summary
    if report.impact_assessment.potential is not None:
        yield "impact_assessment.potential", report.impact_assessment.potential
    for i, item in enumerate(report.recommendations):
        yield f"recommendations[{i}].action", item.action
    for i, item in enumerate(report.indicators_of_compromise):
        if item.context is not None:
            yield f"indicators_of_compromise[{i}].context", item.context
    for i, text in enumerate(report.investigation_limitations):
        yield f"investigation_limitations[{i}]", text


def _checked_evidence(reference: IncidentReport, issues: list[ReportIssue]) -> dict[str, dict]:
    cited = {}
    run_ids = {run.id for run in reference.evidence.queries}
    for row in reference.evidence.results:
        try:
            digest = hashlib.sha256(ledger.canonical_json(row.content)).hexdigest()
        except (TypeError, ValueError):
            digest = ""
        if digest != row.sha256 or row.tool_run_id not in run_ids:
            issues.append(
                ReportIssue(
                    "invalid_evidence", "evidence.results", f"Evidencia no verificable {row.id}"
                )
            )
        else:
            cited[row.id] = row.content
    return cited


def _check_structured(
    report: IncidentReport, reference: IncidentReport, issues: list[ReportIssue]
) -> None:
    for path in (
        "document_information.incident_id",
        "document_information.incident_state",
        "document_information.responsible_analyst",
        "executive_summary.investigation_status",
        "executive_summary.affected_assets",
        "incident_classification",
        "incident_details",
        "affected_assets",
        "evidence",
        "investigation_timeline",
        "investigation_findings",
        "impact_assessment.confirmed",
        "escalation_notes",
        "conclusion.classification",
    ):
        select = attrgetter(path)
        if select(report) != select(reference):
            issues.append(
                ReportIssue("case_mismatch", path, "No coincide con los datos vigentes del caso")
            )


def report_warnings(report: IncidentReport) -> list[ReportWarning]:
    """Recalcula las advertencias a partir del contenido actual del borrador."""
    lang = int(report.language == "en")
    warnings = timeline_warnings(report.investigation_timeline.events, report.language)
    for index, ioc in enumerate(report.indicators_of_compromise):
        if not ioc.source or not ioc.source.strip():
            warnings.append(
                ReportWarning(
                    code="ioc_missing_source",
                    path=f"indicators_of_compromise[{index}].source",
                    detail=(
                        "Falta la fuente declarada del IOC {value}.",
                        "The IOC {value} has no declared source.",
                    )[lang].format(value=ioc.value),
                )
            )
    details = report.incident_details
    milestones = (
        ("incident_details.estimated_start_at", details.estimated_start_at),
        ("incident_details.detected_at", details.detected_at),
        ("incident_details.alert_received_at", details.alert_received_at),
        ("document_information.generated_at", report.document_information.generated_at),
    )
    for (first, earlier), (second, later) in pairwise(
        (name, timestamp) for name, timestamp in milestones if timestamp is not None
    ):
        if earlier > later:
            warnings.append(
                ReportWarning(
                    code="chronology_out_of_order",
                    path=first,
                    detail=(
                        "{first} ({earlier}) es posterior a {second} ({later}).",
                        "{first} ({earlier}) is later than {second} ({later}).",
                    )[lang].format(
                        first=LABELS[first.split(".")[-1]][lang],
                        second=LABELS[second.split(".")[-1]][lang],
                        earlier=earlier.isoformat(),
                        later=later.isoformat(),
                    ),
                )
            )
    return warnings


def validate_report(report: IncidentReport, reference: IncidentReport) -> list[ReportWarning]:
    """Valida contra un borrador reconstruido de los registros del caso."""
    try:
        report = IncidentReport.model_validate(report.model_dump(warnings=False))
    except ValidationError as exc:
        raise ReportValidationError(
            [
                ReportIssue("invalid_field", ".".join(map(str, err["loc"])), err["msg"])
                for err in exc.errors()
            ]
        ) from None

    data = report.model_dump(
        mode="json",
        exclude={
            "evidence": True,
            "investigation_timeline": True,
            "warnings": True,
            "indicators_of_compromise": {"__all__": {"source"}},
        },
    )
    issues = list(_blanks(data, ""))
    _check_structured(report, reference, issues)
    for missing in sorted(
        set(reference.investigation_limitations) - set(report.investigation_limitations)
    ):
        issues.append(ReportIssue("missing_limitation", "investigation_limitations", missing))

    cited = _checked_evidence(reference, issues)
    report_ids = {row.id for row in report.evidence.results}
    usable = {item: content for item, content in cited.items() if item in report_ids}
    supported = []
    for i, finding in enumerate(report.investigation_findings):
        reasons = check_claim(finding, usable)
        for reason in reasons:
            issues.append(
                ReportIssue(reason.code, f"investigation_findings[{i}]", reason.value or "")
            )
        cited_iocs = {
            value
            for item in finding.evidence_ids
            for text in evidence_texts(usable.get(item, {}))
            for value in _ioc_literals(text)
        }
        missing_iocs = dict.fromkeys(
            value for value in _ioc_literals(finding.claim) if value not in cited_iocs
        )
        for value in missing_iocs:
            issues.append(ReportIssue("unsupported_ioc", f"investigation_findings[{i}]", value))
        if not reasons and not missing_iocs and finding in reference.investigation_findings:
            supported.append(finding.claim)

    if (impact := report.impact_assessment.confirmed) is not None:
        for item in impact.evidence_ids:
            if item not in usable:
                issues.append(ReportIssue("missing_evidence", "impact_assessment.confirmed", item))
    verified_iocs = []
    for i, item in enumerate(report.indicators_of_compromise):
        valid = _valid_indicator(item)
        if not valid:
            issues.append(
                ReportIssue("invalid_ioc", f"indicators_of_compromise[{i}].value", item.value)
            )
        chosen = item.evidence_ids or tuple(usable)
        for ref in item.evidence_ids:
            if ref not in usable:
                issues.append(
                    ReportIssue("missing_evidence", f"indicators_of_compromise[{i}]", ref)
                )
        texts = (text for ref in chosen for text in evidence_texts(usable.get(ref, {})))
        present = (
            any(item.value in set(_ioc_literals(text)) for text in texts)
            if item.kind == "url"
            else contains_entity(item.value, texts)
        )
        if valid and present:
            verified_iocs.append(item.value)
        if not present:
            issues.append(
                ReportIssue("unsupported_ioc", f"indicators_of_compromise[{i}].value", item.value)
            )

    # Solo valen los mapeos del caso, ya validados contra su versión de ATT&CK al crearse.
    known = {
        (m.technique_id, m.tactic, m.attack_version, m.status)
        for m in reference.mitre_attack_mapping
    }
    if report.mitre_attack_mapping and not known:
        issues.append(
            ReportIssue(
                "missing_attack_catalog",
                "mitre_attack_mapping",
                "El caso carece de un catálogo ATT&CK versionado",
            )
        )
    elif known:
        for i, m in enumerate(report.mitre_attack_mapping):
            if (m.technique_id, m.tactic, m.attack_version, m.status) not in known:
                issues.append(
                    ReportIssue(
                        "unsupported_attack_mapping", f"mitre_attack_mapping[{i}]", m.technique_id
                    )
                )

    sources = (
        [text for _, text in _narrative(reference)]
        + supported
        + list(evidence_texts(reference.incident_details.model_dump(mode="json")))
        + [
            text
            for event in reference.investigation_timeline.events
            for text in evidence_texts(event.model_dump(mode="json"))
        ]
    )
    sources.extend(verified_iocs)
    sources.extend(item.name for item in reference.evidence.artifacts)
    known_values = {value.casefold() for text in sources for value in literal_values(text)}
    known_iocs = {value for text in sources for value in _ioc_literals(text)}
    for path, text in _narrative(report):
        for value in dict.fromkeys(literal_values(text)):
            if value.casefold() not in known_values:
                issues.append(ReportIssue("unsupported_value", path, value))
        for value in dict.fromkeys(_ioc_literals(text)):
            if value not in known_iocs:
                issues.append(ReportIssue("unsupported_ioc", path, value))

    if issues:
        raise ReportValidationError(issues)
    return report_warnings(report)
