"""Catálogo ATT&CK en la base, versión fijada por caso y mapeos de técnicas (H3-08).

Reglas:
- Un ID inexistente, obsoleto o revocado en la versión del caso se rechaza.
- La versión se fija al primer mapeo (la más reciente cargada) y no cambia después.
- Un mapeo con evidencias del caso queda respaldado; sin ellas, propuesto. Solo un analista
  lo confirma: el modelo nunca confirma una técnica.
"""

import re
import secrets
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.core import states
from vigil_investigate.domain.attack import (
    Catalog,
    MappingStatus,
    Technique,
    TechniqueMapping,
    TelemetrySuggestion,
)
from vigil_investigate.evidence import ledger
from vigil_investigate.storage.tables import (
    attack_catalog,
    attack_log_source,
    attack_tactic,
    attack_technique,
    event,
    evidence,
    investigation,
    technique_mapping,
)

MAX_JUSTIFICATION = 2000
MAX_EVIDENCE = 20


def load_catalog(conn: Connection, catalog: Catalog) -> bool:
    """Guarda el catálogo. False si esa versión ya estaba cargada desde el mismo archivo."""
    row = conn.execute(
        sa.select(attack_catalog.c.sha256).where(attack_catalog.c.version == catalog.version)
    ).first()
    if row is not None:
        if row.sha256 != catalog.sha256:
            raise ValueError(
                f"La versión {catalog.version} ya está cargada desde otro archivo "
                f"(sha256 {row.sha256[:12]}…): un catálogo cargado no se reemplaza"
            )
        return False
    conn.execute(
        sa.insert(attack_catalog).values(
            version=catalog.version,
            name=catalog.name,
            sha256=catalog.sha256,
            loaded_at=datetime.now(UTC),
        )
    )
    if catalog.tactics:
        conn.execute(
            sa.insert(attack_tactic),
            [
                {"version": catalog.version, "tactic_id": t.id, "shortname": t.shortname,
                 "name": t.name}
                for t in catalog.tactics
            ],
        )  # fmt: skip
    conn.execute(
        sa.insert(attack_technique),
        [
            {
                "version": catalog.version,
                "technique_id": t.id,
                "name": t.name,
                "tactics": list(t.tactics),
                "is_subtechnique": t.is_subtechnique,
                "deprecated": t.deprecated,
                "revoked": t.revoked,
                "url": t.url,
            }
            for t in catalog.techniques
        ],
    )
    if catalog.log_sources:
        conn.execute(
            sa.insert(attack_log_source),
            [{"version": catalog.version, **s.model_dump()} for s in catalog.log_sources],
        )
    return True


def _version_key(version: str) -> tuple:
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"[.\-]", version))


def versions(conn: Connection) -> list[str]:
    """Versiones cargadas, de la más reciente a la más antigua."""
    found = conn.execute(sa.select(attack_catalog.c.version)).scalars().all()
    return sorted(found, key=_version_key, reverse=True)


def pin_version(conn: Connection, case_id: str, version: str | None = None) -> str:
    """Versión ATT&CK del caso; la fija si aún no tiene (por defecto, la más reciente)."""
    case = states.get(conn, case_id, lock=True)
    if case.attack_version is not None:
        if version is not None and version != case.attack_version:
            raise ValueError(
                f"El caso {case_id} ya usa ATT&CK {case.attack_version}: la versión no cambia"
            )
        return case.attack_version
    loaded = versions(conn)
    if not loaded:
        raise LookupError("No hay ningún catálogo ATT&CK cargado: usa vigil attack load")
    if version is not None and version not in loaded:
        raise LookupError(f"ATT&CK {version} no está cargado (cargados: {', '.join(loaded)})")
    version = version or loaded[0]
    sha256 = conn.execute(
        sa.select(attack_catalog.c.sha256).where(attack_catalog.c.version == version)
    ).scalar_one()
    now = datetime.now(UTC)
    conn.execute(
        sa.update(investigation)
        .where(investigation.c.id == case_id)
        .values(attack_version=version, updated_at=now)
    )
    ledger.append(
        conn, case_id, "attack_version_pinned", {"version": version, "sha256": sha256}, now
    )
    return version


def technique(conn: Connection, version: str, technique_id: str) -> Technique | None:
    row = conn.execute(
        sa.select(attack_technique).where(
            attack_technique.c.version == version,
            attack_technique.c.technique_id == technique_id.upper(),
        )
    ).first()
    if row is None:
        return None
    data = row._asdict()
    return Technique(
        id=data.pop("technique_id"), **{k: v for k, v in data.items() if k != "version"}
    )


def valid_technique(conn: Connection, version: str, technique_id: str) -> Technique:
    """La técnica vigente en esa versión, o ValueError con el motivo del rechazo."""
    found = technique(conn, version, technique_id)
    if found is None:
        raise ValueError(f"{technique_id} no existe en ATT&CK {version}")
    if found.revoked:
        raise ValueError(f"{found.id} está revocada en ATT&CK {version}")
    if found.deprecated:
        raise ValueError(f"{found.id} está obsoleta en ATT&CK {version}")
    return found


def _tactic(conn: Connection, version: str, found: Technique, tactic: str | None) -> str | None:
    if tactic is None:
        return found.tactics[0] if len(found.tactics) == 1 else None
    # Por ID (TA0006) o por nombre corto (credential-access).
    tactic_id = conn.execute(
        sa.select(attack_tactic.c.tactic_id).where(
            attack_tactic.c.version == version,
            sa.or_(
                attack_tactic.c.tactic_id == tactic.upper(),
                attack_tactic.c.shortname == tactic.lower(),
            ),
        )
    ).scalar()
    if tactic_id is None or tactic_id not in found.tactics:
        raise ValueError(
            f"{tactic} no es una táctica de {found.id} en ATT&CK {version} "
            f"(válidas: {', '.join(found.tactics) or 'ninguna'})"
        )
    return tactic_id


def _mapping(row) -> TechniqueMapping:
    data = row._asdict()
    data["evidence_ids"] = tuple(data["evidence_ids"])
    return TechniqueMapping.model_validate(data)


def mappings(conn: Connection, case_id: str) -> list[TechniqueMapping]:
    rows = conn.execute(
        sa.select(technique_mapping)
        .where(technique_mapping.c.investigation_id == case_id)
        .order_by(technique_mapping.c.created_at, technique_mapping.c.id)
    ).all()
    return [_mapping(r) for r in rows]


def propose_mapping(
    conn: Connection,
    case_id: str,
    technique_id: str,
    justification: str,
    evidence_ids: tuple[str, ...] = (),
    tactic: str | None = None,
    proposed_by: str = "model",
) -> TechniqueMapping:
    justification = justification.strip()
    if not justification:
        raise ValueError("Un mapeo ATT&CK necesita una justificación")
    if len(justification) > MAX_JUSTIFICATION:
        raise ValueError(f"La justificación supera {MAX_JUSTIFICATION} caracteres")
    evidence_ids = tuple(dict.fromkeys(evidence_ids))
    if len(evidence_ids) > MAX_EVIDENCE:
        raise ValueError(f"Un mapeo admite como máximo {MAX_EVIDENCE} evidencias")
    known = set(
        conn.execute(
            sa.select(evidence.c.id).where(
                evidence.c.investigation_id == case_id, evidence.c.id.in_(evidence_ids)
            )
        ).scalars()
    )
    if missing := [e for e in evidence_ids if e not in known]:
        raise ValueError(f"Evidencias que no son del caso {case_id}: {', '.join(missing)}")

    version = pin_version(conn, case_id)
    found = valid_technique(conn, version, technique_id)
    tactic_id = _tactic(conn, version, found, tactic)
    duplicate = conn.execute(
        sa.select(technique_mapping.c.id).where(
            technique_mapping.c.investigation_id == case_id,
            technique_mapping.c.technique_id == found.id,
            technique_mapping.c.tactic_id.is_not_distinct_from(tactic_id),
        )
    ).scalar()
    if duplicate is not None:
        raise ValueError(f"{found.id} ya está mapeada en este caso ({duplicate})")

    now = datetime.now(UTC)
    item = TechniqueMapping(
        id=f"TM-{secrets.token_hex(6)}",
        investigation_id=case_id,
        attack_version=version,
        technique_id=found.id,
        tactic_id=tactic_id,
        justification=justification,
        evidence_ids=evidence_ids,
        status=MappingStatus.SUPPORTED if evidence_ids else MappingStatus.PROPOSED,
        proposed_by=proposed_by,
        created_at=now,
        updated_at=now,
    )
    conn.execute(sa.insert(technique_mapping).values(**item.model_dump()))
    ledger.append(
        conn,
        case_id,
        "technique_mapped",
        {
            "mapping_id": item.id,
            "version": version,
            "technique_id": item.technique_id,
            "tactic_id": tactic_id,
            "status": item.status.value,
            "evidence_ids": list(evidence_ids),
            "by": proposed_by,
        },
        now,
    )
    return item


def confirm_mapping(
    conn: Connection, case_id: str, mapping_id: str, analyst: str
) -> TechniqueMapping:
    """Un analista confirma un mapeo. Uno sin evidencias del caso no se confirma."""
    if not analyst:
        raise ValueError("Confirmar una técnica requiere un analista")
    row = conn.execute(
        sa.select(technique_mapping)
        .where(
            technique_mapping.c.id == mapping_id, technique_mapping.c.investigation_id == case_id
        )
        .with_for_update()
    ).first()
    if row is None:
        raise LookupError(f"No existe el mapeo {mapping_id} en el caso {case_id}")
    item = _mapping(row)
    if item.status is MappingStatus.CONFIRMED:
        return item
    if item.status is not MappingStatus.SUPPORTED:
        raise ValueError(f"{mapping_id} no está respaldado por evidencias del caso")
    now = datetime.now(UTC)
    conn.execute(
        sa.update(technique_mapping)
        .where(technique_mapping.c.id == mapping_id)
        .values(status=MappingStatus.CONFIRMED, confirmed_by=analyst, updated_at=now)
    )
    ledger.append(
        conn,
        case_id,
        "technique_mapping_confirmed",
        {"mapping_id": mapping_id, "technique_id": item.technique_id, "by": analyst},
        now,
    )
    return item.model_copy(
        update={"status": MappingStatus.CONFIRMED, "confirmed_by": analyst, "updated_at": now}
    )


# --- Telemetría faltante (H3-09) ---

# Data components de ATT&CK que cubren los eventos de cada parser (los nombres son los del
# catálogo, sin distinguir mayúsculas).
# shortcut: tabla escrita a mano por parser; si una versión renombra un componente, se sugiere
# de más (lo seguro). Revisarla al añadir un parser.
PARSER_COMPONENTS = {
    "windows_security": frozenset({"logon session creation", "user account authentication"}),
    "linux_auth": frozenset({"logon session creation", "user account authentication"}),
    # Sysmon 1 y 3; el 22 (consulta DNS) no tiene un componente equivalente claro.
    "sysmon": frozenset({"process creation", "network connection creation"}),
    "powershell": frozenset({"script execution", "command execution"}),
}
MAX_SOURCES = 10


def covered_components(conn: Connection, case_id: str) -> frozenset[str]:
    parsers = conn.execute(
        sa.select(event.c.parser).where(event.c.investigation_id == case_id).distinct()
    ).scalars()
    # Los eventos guardan el parser con su versión (linux_auth@1).
    names = {p.partition("@")[0] for p in parsers}
    return frozenset().union(*(PARSER_COMPONENTS.get(n, frozenset()) for n in names))


def missing_telemetry(
    conn: Connection, case_id: str
) -> tuple[list[TelemetrySuggestion], list[str]]:
    """Por cada técnica mapeada, los data components con los que ATT&CK la detecta y que
    los eventos del caso no cubren. Sugerencias para el analista: no cambian la confianza."""
    case = states.get(conn, case_id)
    found = mappings(conn, case_id)
    if case.attack_version is None or not found:
        return [], []
    covered = covered_components(conn, case_id)
    rows = conn.execute(
        sa.select(attack_log_source)
        .where(
            attack_log_source.c.version == case.attack_version,
            attack_log_source.c.technique_id.in_(sorted({m.technique_id for m in found})),
        )
        .order_by(attack_log_source.c.id)
    ).all()
    grouped: dict[tuple[str, str], list] = {}
    for r in rows:
        if r.data_component.lower() not in covered:
            grouped.setdefault((r.technique_id, r.data_component), []).append(r)
    suggestions = [
        TelemetrySuggestion(
            technique_id=tid,
            data_component=component,
            log_sources=tuple(dict.fromkeys(f"{r.name}: {r.channel}" for r in items))[:MAX_SOURCES],
            analytics=tuple(dict.fromkeys(r.analytic_id for r in items)),
            platforms=tuple(dict.fromkeys(r.platform for r in items if r.platform)),
        )
        for (tid, component), items in sorted(grouped.items())
    ]
    with_sources = {r.technique_id for r in rows}
    limitations = [
        f"ATT&CK {case.attack_version} no trae analíticas para {tid}: no se sugiere telemetría"
        for tid in sorted({m.technique_id for m in found} - with_sources)
    ]
    return suggestions, limitations
