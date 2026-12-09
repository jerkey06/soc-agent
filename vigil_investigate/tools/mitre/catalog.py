"""Lee el bundle STIX oficial de ATT&CK (p. ej. enterprise-attack-20.1.json).

Las tácticas salen del propio bundle (x-mitre-tactic), nunca de una lista escrita a mano,
porque cambian entre versiones. Se guardan también las técnicas obsoletas y revocadas para
poder decir por qué se rechaza un ID.

Desde ATT&CK v18, una Detection Strategy (x-mitre-detection-strategy) "detects" una técnica
y agrupa analíticas (x_mitre_analytic_refs). Cada analítica (x-mitre-analytic) nombra sus
fuentes de registro (x_mitre_log_source_references) con su data component. Un bundle
anterior a v18 no las trae y el catálogo queda sin fuentes.
"""

import hashlib
import json

from vigil_investigate.domain.attack import Catalog, LogSource, Tactic, Technique

MAX_BYTES = 256 * 1024 * 1024


def _external_id(obj: dict) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url")
    return None, None


def _retired(o: dict) -> bool:
    return bool(o.get("revoked") or o.get("x_mitre_deprecated"))


def _log_sources(objects: list[dict], technique_ids: dict[str, str]) -> list[LogSource]:
    by_id = {o.get("id"): o for o in objects if not _retired(o)}
    found: dict[tuple, LogSource] = {}
    for rel in objects:
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "detects":
            continue
        strategy = by_id.get(rel.get("source_ref"))
        tid = technique_ids.get(rel.get("target_ref"))
        if _retired(rel) or tid is None or not strategy:
            continue
        if strategy.get("type") != "x-mitre-detection-strategy":
            continue
        for ref in strategy.get("x_mitre_analytic_refs") or []:
            analytic = by_id.get(ref)
            if not analytic or analytic.get("type") != "x-mitre-analytic":
                continue
            platform = next(iter(analytic.get("x_mitre_platforms") or []), None)
            for src in analytic.get("x_mitre_log_source_references") or []:
                component = by_id.get(src.get("x_mitre_data_component_ref"))
                if not component or not src.get("name") or not src.get("channel"):
                    continue
                item = LogSource(
                    technique_id=tid,
                    strategy_id=_external_id(strategy)[0] or strategy["id"],
                    analytic_id=_external_id(analytic)[0] or analytic["id"],
                    platform=platform,
                    data_component=component.get("name") or component["id"],
                    name=src["name"],
                    channel=src["channel"],
                )
                found[tuple(item.model_dump().values())] = item
    return list(found.values())


def parse_bundle(data: bytes, version: str | None = None) -> Catalog:
    """Catálogo a partir del bundle. version solo hace falta si el bundle no la declara."""
    if len(data) > MAX_BYTES:
        raise ValueError("El bundle supera el tamaño máximo")
    try:
        bundle = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"El archivo no es JSON válido: {e}") from None
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("El archivo no es un bundle STIX")
    objects = [o for o in bundle.get("objects") or [] if isinstance(o, dict)]

    collection = next((o for o in objects if o.get("type") == "x-mitre-collection"), {})
    declared = collection.get("x_mitre_version")
    if version and declared and version != declared:
        raise ValueError(f"El bundle es la versión {declared}, no {version}")
    version = version or declared
    if not version:
        raise ValueError("El bundle no declara su versión: indícala con --version")

    tactics: dict[str, Tactic] = {}  # por shortname
    for o in objects:
        if o.get("type") != "x-mitre-tactic" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid, _ = _external_id(o)
        if tid and o.get("x_mitre_shortname"):
            tactics[o["x_mitre_shortname"]] = Tactic(
                id=tid, shortname=o["x_mitre_shortname"], name=o.get("name") or tid
            )

    techniques: dict[str, Technique] = {}
    active: dict[str, str] = {}  # STIX id → T…, solo técnicas vigentes
    for o in objects:
        if o.get("type") != "attack-pattern":
            continue
        tid, url = _external_id(o)
        if not tid:
            continue
        phases = [
            p.get("phase_name")
            for p in o.get("kill_chain_phases") or []
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        item = Technique(
            id=tid,
            name=o.get("name") or tid,
            tactics=tuple(dict.fromkeys(tactics[p].id for p in phases if p in tactics)),
            is_subtechnique=bool(o.get("x_mitre_is_subtechnique")),
            deprecated=bool(o.get("x_mitre_deprecated")),
            revoked=bool(o.get("revoked")),
            url=url,
        )
        # Si un ID aparece dos veces, gana el objeto vigente.
        current = techniques.get(tid)
        if current is None or (current.deprecated or current.revoked) >= (
            item.deprecated or item.revoked
        ):
            techniques[tid] = item
        if not (item.deprecated or item.revoked) and o.get("id"):
            active[o["id"]] = tid
    if not techniques:
        raise ValueError("El bundle no contiene técnicas de ATT&CK")
    return Catalog(
        version=str(version),
        name=collection.get("name") or "ATT&CK",
        sha256=hashlib.sha256(data).hexdigest(),
        tactics=tuple(sorted(tactics.values(), key=lambda t: t.id)),
        techniques=tuple(sorted(techniques.values(), key=lambda t: t.id)),
        log_sources=tuple(_log_sources(objects, active)),
    )
