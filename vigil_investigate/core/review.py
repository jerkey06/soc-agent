"""Revisión humana de un caso analizado (H5-05, PRD §13 «Revisión antes de aprobar»).

Solo un analista revisa. La primera acción de revisión pasa el caso de ANALIZADA a
EN_REVISION. Desde ahí el analista corrige la evaluación, aprueba (CERRADA), escala
(ESCALADA) o pide más investigación (RECOLECTANDO). Todo queda en human_action y en el ledger.

Una corrección se guarda como una evaluación nueva (case_assessment) con el bloque
"correction": la regla que se corrige, la justificación y cada cambio. Así el informe muestra
la clasificación vigente sin otra fuente de verdad, y la evaluación original no se toca.
"""

import hashlib
import secrets
from datetime import UTC, datetime
from typing import Annotated

import sqlalchemy as sa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, ConfigDict, StringConstraints, model_validator
from sqlalchemy.engine import Connection

from vigil_investigate.core import states
from vigil_investigate.domain.assessment import AssessmentResult
from vigil_investigate.domain.models import (
    Classification,
    Confidence,
    Investigation,
    LedgerEntry,
    Severity,
)
from vigil_investigate.domain.models import InvestigationState as S
from vigil_investigate.evidence import ledger, signing
from vigil_investigate.storage.tables import final_report, human_action, investigation

Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
FIELDS = ("classification", "confidence", "severity")


class Correction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    classification: Classification | None = None
    confidence: Confidence | None = None
    severity: Severity | None = None
    reason: Reason

    @model_validator(mode="after")
    def _something(self) -> "Correction":
        if all(getattr(self, f) is None for f in FIELDS):
            raise ValueError("Indica la clasificación, la confianza o la severidad corregidas")
        return self


def _analyst(analyst: str | None) -> str:
    if not analyst:
        raise ValueError("Revisar un caso requiere un analista")
    return analyst


def start(conn: Connection, case_id: str, analyst: str) -> Investigation:
    """Pasa a EN_REVISION un caso ANALIZADA; exige que esté en revisión."""
    case = states.get(conn, case_id, lock=True)
    if case.state == S.ANALIZADA:
        case = states.transition(
            conn, case_id, S.EN_REVISION, analyst=_analyst(analyst), reason="revisión iniciada"
        )
    if case.state != S.EN_REVISION:
        raise states.TransitionError(
            f"El caso {case_id} está {case.state}: solo se revisa un caso analizado"
        )
    return case


def latest_assessment(entries: list[LedgerEntry]) -> LedgerEntry | None:
    return next((e for e in reversed(entries) if e.entry_type == "case_assessment"), None)


def correct(
    conn: Connection, case_id: str, analyst: str, correction: Correction
) -> AssessmentResult:
    """Corrige la evaluación vigente y registra la regla, la justificación y los cambios."""
    analyst = _analyst(analyst)
    with conn.begin_nested():
        start(conn, case_id, analyst)
        entry = latest_assessment(ledger.entries(conn, case_id))
        if entry is None:
            raise ValueError(f"El caso {case_id} no tiene una evaluación que corregir")
        previous = AssessmentResult.model_validate(entry.content)
        changes = {
            field: {"from": getattr(previous, field), "to": value}
            for field in FIELDS
            if (value := getattr(correction, field)) is not None
            and value != getattr(previous, field)
        }
        if not changes:
            raise ValueError("La corrección no cambia la evaluación vigente")
        updated = previous.model_copy(update={f: c["to"] for f, c in changes.items()})

        now = datetime.now(UTC)
        conn.execute(
            sa.update(investigation)
            .where(investigation.c.id == case_id)
            .values(updated_at=now, **{f: c["to"] for f, c in changes.items()})
        )
        conn.execute(
            sa.insert(human_action),
            [
                {
                    "id": f"HA-{secrets.token_hex(6)}",
                    "investigation_id": case_id,
                    "user": analyst,
                    "action": f"correction:{field}",
                    "reason": correction.reason,
                    "created_at": now,
                }
                for field in changes
            ],
        )
        ledger.append(
            conn,
            case_id,
            "case_assessment",
            entry.content
            | updated.model_dump(mode="json")
            | {
                "analyst": analyst,
                "correction": {
                    "by": analyst,
                    "rule": previous.rule,
                    "reason": correction.reason,
                    "changes": {
                        f: {"from": c["from"] and str(c["from"]), "to": str(c["to"])}
                        for f, c in changes.items()
                    },
                },
            },
            created_at=now,
        )
        return updated


def decide(
    conn: Connection, case_id: str, analyst: str, target: S, reason: str | None
) -> Investigation:
    """Aprobar (CERRADA), escalar (ESCALADA) o pedir más investigación (RECOLECTANDO)."""
    if target not in (S.CERRADA, S.ESCALADA, S.RECOLECTANDO):
        raise ValueError(f"Decisión de revisión no válida: {target}")
    if target is not S.CERRADA and not (reason and reason.strip()):
        raise ValueError("Escalar o pedir más investigación requiere un motivo")
    analyst = _analyst(analyst)
    with conn.begin_nested():
        start(conn, case_id, analyst)
        return states.transition(conn, case_id, target, analyst=analyst, reason=reason)


def finalize(
    conn: Connection, case_id: str, reports: dict[str, str], signer: Ed25519PrivateKey
) -> LedgerEntry:
    """Guarda la versión final de cada idioma, registra sus hashes y firma esa entrada (H5-06).

    La entrada report_final encadena todo el caso; report_signature firma su entry_hash.
    """
    now = datetime.now(UTC)
    hashes = {}
    for language, text in reports.items():
        data = text.encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        conn.execute(
            sa.insert(final_report).values(
                investigation_id=case_id,
                language=language,
                sha256=digest,
                content=text,
                created_at=now,
            )
        )
        hashes[language] = {"sha256": digest, "bytes": len(data)}
    entry = ledger.append(
        conn, case_id, "report_final", {"format": "json", "reports": hashes}, created_at=now
    )
    ledger.append(
        conn,
        case_id,
        "report_signature",
        signing.sign(signer, case_id, entry.seq, entry.entry_hash),
        created_at=now,
    )
    return entry
