"""Abre un caso local desde una alerta y ejecuta el playbook de autenticación."""

import json
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

import sqlalchemy as sa
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    IPvAnyAddress,
    StringConstraints,
    model_validator,
)
from sqlalchemy.engine import Connection

from soc_agent.app import cases
from soc_agent.core.ingest import ingest
from soc_agent.core.playbook_runner import TelemetryGap
from soc_agent.domain.assessment import AssessmentFacts
from soc_agent.domain.models import Alert, DataPolicy
from soc_agent.domain.models import InvestigationState as State
from soc_agent.evidence import ledger
from soc_agent.evidence.citations import read_citations
from soc_agent.evidence.store import ArtifactStore
from soc_agent.playbooks import builtin_definition, builtin_ids
from soc_agent.playbooks.schema import load_playbook
from soc_agent.storage.tables import alert
from soc_agent.tools.logs import linux_auth, windows_security

_MAX_ALERT_BYTES = 1024 * 1024
Source = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]


class _Window(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    start: AwareDatetime | None = None
    end: AwareDatetime | None = None

    @model_validator(mode="after")
    def _ordered(self) -> "_Window":
        if self.start is not None and self.end is not None and self.start >= self.end:
            raise ValueError("window.start debe ser anterior a window.end")
        return self


class _AlertInput(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)

    alert_category: Literal["authentication_failure"]
    source: Source = "json"
    rule: Label | None = None
    source_ip: IPvAnyAddress | None = None
    target_account: Label | None = None
    target_host: Label | None = None
    detected_at: AwareDatetime | None = None
    window: _Window | None = None


class InvestigationRun(cases.CaseStatus):
    missing_data: list[str]
    telemetry_gaps: list[TelemetryGap]
    escalation_reasons: list[str]


def list_playbooks() -> list[tuple[str, int]]:
    definitions = (load_playbook(builtin_definition(name)) for name in builtin_ids())
    return [(item.id, item.version) for item in definitions]


def _read_alert(path: Path) -> tuple[bytes, dict, _AlertInput]:
    with path.open("rb") as source:
        raw = source.read(_MAX_ALERT_BYTES + 1)
    if len(raw) > _MAX_ALERT_BYTES:
        raise ValueError("La alerta supera 1 MiB")
    try:
        payload = json.loads(raw.decode("utf-8-sig"))
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        encoded.encode("utf-8")
    except (ValueError, RecursionError):
        raise ValueError("La alerta debe ser un objeto JSON válido en UTF-8") from None
    return raw, payload, _AlertInput.model_validate(payload)


def _record_observations(conn: Connection, case_id: str) -> tuple[str, ...]:
    descriptions = {
        "failures": "fallos de inicio de sesión",
        "success_after": "inicios de sesión correctos después de los fallos",
    }
    observed = []
    for entry in ledger.entries(conn, case_id):
        if entry.entry_type != "playbook_step" or entry.content["status"] != "ok":
            continue
        label = descriptions.get(entry.content["step_id"])
        if label is None:
            continue
        refs = entry.content["evidence_ids"]
        cited, _ = read_citations(conn, case_id, refs)
        for ref, content in cited.items():
            count = len(content["events"])
            result = cases.review_claim(
                conn,
                case_id,
                {
                    "claim": f"La consulta registró {count} {label}.",
                    "kind": "observed",
                    "evidence_ids": [ref],
                    "entities": [],
                },
            )
            if result.status == "validated":
                observed.append(ref)
    return tuple(observed)


def investigate_alert(
    conn: Connection,
    store: ArtifactStore,
    alert_path: Path,
    logs: Sequence[Path],
    analyst: str,
    *,
    assess: bool = True,
) -> InvestigationRun:
    """Conserva los originales y ejecuta solo el playbook local incluido con el paquete."""
    raw, payload, inputs = _read_alert(alert_path)
    case = cases.open_case(conn, analyst, DataPolicy.LOCAL)
    original = cases.add_artifact(conn, store, case.id, alert_path, contents=raw)
    item = Alert(
        id=f"AL-{secrets.token_hex(6)}",
        investigation_id=case.id,
        source=inputs.source,
        rule=inputs.rule,
        payload=payload,
        received_at=datetime.now(UTC),
    )
    try:
        conn.execute(sa.insert(alert).values(**item.model_dump()))
    except sa.exc.DataError:
        raise ValueError("La alerta contiene datos incompatibles con el almacenamiento") from None
    ledger.append(
        conn,
        case.id,
        "alert_received",
        {"alert_id": item.id, "artifact_id": original.id},
        created_at=item.received_at,
    )

    seen = set()
    for path in logs:
        log = cases.add_artifact(conn, store, case.id, path)
        parser = windows_security.NAME if path.suffix.lower() == ".evtx" else linux_auth.NAME
        if (log.id, parser) not in seen:
            ingest(conn, store, case.id, log.id, parser)
            seen.add((log.id, parser))

    facts = payload | inputs.model_dump(mode="json")
    result = cases.execute_playbook(conn, store, case.id, builtin_definition("brute-force"), facts)
    observed = _record_observations(conn, case.id)
    if assess and result.state == State.RECOLECTANDO:
        cases.assess_case(conn, case.id, AssessmentFacts(activity_observed=observed))
    return InvestigationRun(
        **cases.case_status(conn, case.id).model_dump(),
        missing_data=result.missing_data,
        telemetry_gaps=result.telemetry_gaps,
        escalation_reasons=result.escalation_reasons,
    )
