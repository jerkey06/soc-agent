"""`vigil corrections`: registro de correcciones del analista (H5-08, PRD §5.10).

Solo consulta. Cada corrección de `vigil review` es una entrada case_assessment del ledger con el
bloque correction (regla corregida, justificación, valores anterior y nuevo). Aquí se listan y se
agrupan por regla y cambio para ver patrones recurrentes. Nada de esto cambia reglas, playbooks
ni políticas: el PRD exige casos documentados y revisados, no ajustes automáticos.
"""

from collections import defaultdict
from datetime import datetime

import sqlalchemy as sa
from pydantic import BaseModel
from sqlalchemy.engine import Connection

from vigil_investigate.storage.tables import ledger_entry


class Change(BaseModel):
    before: str | None
    after: str


class CorrectionRecord(BaseModel):
    case_id: str
    seq: int  # posición en el ledger del caso: se comprueba con vigil verify
    created_at: datetime
    analyst: str
    rule: str  # regla de evaluación que el analista corrigió
    reason: str
    changes: dict[str, Change]  # classification, confidence, severity


class CorrectionPattern(BaseModel):
    """Correcciones iguales (misma regla, campo y cambio) en distintos casos."""

    rule: str
    field: str
    change: Change
    count: int
    cases: list[str]


def list_corrections(
    conn: Connection,
    *,
    rule: str | None = None,
    analyst: str | None = None,
    case_id: str | None = None,
    limit: int = 200,
) -> list[CorrectionRecord]:
    correction = ledger_entry.c.content["correction"]
    query = sa.select(ledger_entry).where(
        ledger_entry.c.entry_type == "case_assessment",
        ledger_entry.c.content.has_key("correction"),
    )
    if rule:
        query = query.where(correction["rule"].astext == rule)
    if analyst:
        query = query.where(correction["by"].astext == analyst)
    if case_id:
        query = query.where(ledger_entry.c.investigation_id == case_id)
    rows = conn.execute(
        query.order_by(
            ledger_entry.c.created_at.desc(),
            ledger_entry.c.investigation_id,
            ledger_entry.c.seq.desc(),
        ).limit(limit)
    )
    records = []
    for r in rows:
        c = r.content["correction"]
        records.append(
            CorrectionRecord(
                case_id=r.investigation_id,
                seq=r.seq,
                created_at=r.created_at,
                analyst=c["by"],
                rule=c["rule"],
                reason=c["reason"],
                changes={
                    f: Change(before=v["from"], after=v["to"]) for f, v in c["changes"].items()
                },
            )
        )
    return records


def patterns(records: list[CorrectionRecord]) -> list[CorrectionPattern]:
    """Agrupa por (regla, campo, antes, después); las más repetidas primero."""
    groups: dict[tuple, list[str]] = defaultdict(list)
    for r in records:
        for field, change in r.changes.items():
            groups[(r.rule, field, change.before, change.after)].append(r.case_id)
    found = [
        CorrectionPattern(
            rule=rule,
            field=field,
            change=Change(before=before, after=after),
            count=len(cases),
            cases=sorted(set(cases)),
        )
        for (rule, field, before, after), cases in groups.items()
    ]
    return sorted(found, key=lambda p: (-p.count, p.rule, p.field))
