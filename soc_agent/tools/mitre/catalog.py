"""Lee el bundle STIX oficial de ATT&CK (p. ej. enterprise-attack-20.1.json).

Las tácticas salen del propio bundle (x-mitre-tactic), nunca de una lista escrita a mano,
porque cambian entre versiones. Se guardan también las técnicas obsoletas y revocadas para
poder decir por qué se rechaza un ID.
"""

import hashlib
import json

from soc_agent.domain.attack import Catalog, Tactic, Technique

MAX_BYTES = 256 * 1024 * 1024


def _external_id(obj: dict) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url")
    return None, None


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
    if not techniques:
        raise ValueError("El bundle no contiene técnicas de ATT&CK")
    return Catalog(
        version=str(version),
        name=collection.get("name") or "ATT&CK",
        sha256=hashlib.sha256(data).hexdigest(),
        tactics=tuple(sorted(tactics.values(), key=lambda t: t.id)),
        techniques=tuple(sorted(techniques.values(), key=lambda t: t.id)),
    )
