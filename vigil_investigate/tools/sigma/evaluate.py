"""Herramienta sigma.evaluate: el conjunto curado de reglas Sigma sobre los eventos del caso.

Cada coincidencia lleva el autor de la regla, el enlace y la licencia (DRL 1.1), también en
el resumen que ve el modelo.
"""

from datetime import datetime
from functools import cache

from pydantic import BaseModel, ConfigDict, Field

from vigil_investigate.tools.contract import ToolContext, ToolOutput, ToolSpec
from vigil_investigate.tools.sigma import CATEGORIES, LICENSE, Rule, load_rules

MAX_EVENTS = 20_000
MAX_MATCHES = 500
PAGE = 500
_TELEMETRY = {
    "process_creation": "creación de procesos (Sysmon 1)",
    "ps_script": "bloques de script de PowerShell (4104)",
}


@cache
def curated_rules() -> tuple[Rule, ...]:
    return tuple(load_rules())


class SigmaIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_ids: list[str] | None = Field(default=None, min_length=1, max_length=50)


class RuleInfo(BaseModel):
    id: str
    title: str
    author: str
    level: str
    category: str
    rule_url: str
    license: str = LICENSE


class SigmaMatch(BaseModel):
    rule_id: str
    title: str
    author: str
    level: str
    tags: list[str]
    rule_url: str
    license: str = LICENSE
    event_id: int
    artifact_id: str
    source_ref: str
    time_utc: datetime
    host: str | None
    user: str | None
    process: str | None


class SigmaOut(BaseModel):
    rules: list[RuleInfo]
    matches: list[SigmaMatch]
    events_scanned: int
    truncated: bool


def evaluate(args: SigmaIn, ctx: ToolContext) -> ToolOutput:
    rules = list(curated_rules())
    if args.rule_ids is not None:
        unknown = set(args.rule_ids) - {r.id for r in rules}
        if unknown:
            return ToolOutput(
                status="error", limitations=[f"Reglas desconocidas: {', '.join(sorted(unknown))}"]
            )
        rules = [r for r in rules if r.id in set(args.rule_ids)]

    by_class: dict[int, list[Rule]] = {}
    for rule in rules:
        by_class.setdefault(rule.class_uid, []).append(rule)
    matches: list[SigmaMatch] = []
    seen_classes: set[int] = set()
    scanned, truncated, cursor = 0, False, None
    while True:
        events, cursor = ctx.scan_events(frozenset(by_class), cursor, PAGE)
        for e in events:
            seen_classes.add(e.class_uid)
            for rule in by_class.get(e.class_uid, ()):
                if rule.matches(e):
                    if len(matches) >= MAX_MATCHES:
                        truncated = True
                        break
                    matches.append(
                        SigmaMatch(
                            rule_id=rule.id, title=rule.title, author=rule.author,
                            level=rule.level, tags=list(rule.tags), rule_url=rule.url,
                            event_id=e.id, artifact_id=e.artifact_id, source_ref=e.source_ref,
                            time_utc=e.time_utc, host=e.host, user=e.user, process=e.process,
                        )
                    )  # fmt: skip
            if truncated:
                break
        scanned += len(events)
        if truncated or cursor is None:
            break
        if scanned >= MAX_EVENTS:
            truncated = True
            break

    limitations = []
    for category, (class_uid, _, _) in CATEGORIES.items():
        pending = [r for r in rules if r.category == category]
        if pending and class_uid not in seen_classes:
            limitations.append(
                f"No hay eventos de {_TELEMETRY[category]} en el caso: "
                f"{len(pending)} reglas Sigma no tuvieron datos que evaluar"
            )
    if truncated:
        limitations.append(
            f"Evaluación recortada: como máximo {MAX_EVENTS} eventos y {MAX_MATCHES} coincidencias"
        )

    per_rule: dict[str, list[SigmaMatch]] = {}
    for m in matches:
        per_rule.setdefault(m.rule_id, []).append(m)
    summary = {
        "rules_evaluated": len(rules),
        "events_scanned": scanned,
        "match_count": len(matches),
        "high_matches": sum(m.level in ("high", "critical") for m in matches),
        "matches": [
            {
                "rule": items[0].title,
                "rule_id": rule_id,
                "author": items[0].author,  # DRL 1.1: el autor acompaña a cada coincidencia
                "level": items[0].level,
                "count": len(items),
                "events": [f"{m.artifact_id}:{m.source_ref}" for m in items[:3]],
            }
            for rule_id, items in per_rule.items()
        ],
        "license": f"Reglas de SigmaHQ bajo {LICENSE}",
    }
    data = SigmaOut(
        rules=[
            RuleInfo(
                id=r.id,
                title=r.title,
                author=r.author,
                level=r.level,
                category=r.category,
                rule_url=r.url,
            )
            for r in rules
        ],
        matches=matches,
        events_scanned=scanned,
        truncated=truncated,
    )
    if truncated:
        status = "partial"
    else:
        status = "ok" if matches else "no_results"
    return ToolOutput(status=status, data=data, summary=summary, limitations=limitations)


SPEC = ToolSpec(
    name="sigma.evaluate",
    version="1",
    description=(
        "Evalúa el conjunto curado de reglas Sigma (SigmaHQ, DRL 1.1) sobre los eventos "
        "normalizados del caso: creación de procesos de Sysmon y bloques de script de "
        "PowerShell. Devuelve cada coincidencia con el autor de la regla."
    ),
    permission="read",
    input_model=SigmaIn,
    output_model=SigmaOut,
    timeout_s=120,
)
