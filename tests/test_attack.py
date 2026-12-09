"""Catálogo ATT&CK versionado y mapeos de técnicas (H3-08), con un bundle STIX sintético."""

import json

import pytest
import sqlalchemy as sa

from soc_agent.app import attack as attack_app
from soc_agent.app.cases import add_artifact, run_tool
from soc_agent.app.reports import build_incident_report, validate_incident_report
from soc_agent.core import attack, states
from soc_agent.domain.attack import MappingStatus
from soc_agent.evidence import ledger
from soc_agent.evidence.store import ArtifactStore
from soc_agent.reporting.models import AttackMapping
from soc_agent.reporting.validation import ReportValidationError
from soc_agent.storage.tables import investigation
from soc_agent.tools.mitre.catalog import parse_bundle

CASE_ID = "INC-TEST-1"


def _ref(external_id):
    return [{"source_name": "mitre-attack", "external_id": external_id,
             "url": f"https://attack.mitre.org/x/{external_id}"}]  # fmt: skip


def _tactic(tid, shortname, name):
    return {"type": "x-mitre-tactic", "name": name, "x_mitre_shortname": shortname,
            "external_references": _ref(tid)}  # fmt: skip


def _technique(tid, name, *phases, **extra):
    return {
        "type": "attack-pattern",
        "name": name,
        "external_references": _ref(tid),
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases],
        "x_mitre_is_subtechnique": "." in tid,
        **extra,
    }


def bundle(version="20.1") -> bytes:
    objects = [
        {"type": "x-mitre-collection", "name": "Enterprise ATT&CK", "x_mitre_version": version},
        _tactic("TA0006", "credential-access", "Credential Access"),
        _tactic("TA0002", "execution", "Execution"),
        _tactic("TA0005", "defense-evasion", "Defense Evasion"),
        _technique("T1110", "Brute Force", "credential-access"),
        _technique("T1110.001", "Password Guessing", "credential-access"),
        _technique("T1059.001", "PowerShell", "execution"),
        _technique("T1027", "Obfuscated Files or Information", "defense-evasion", "execution"),
        _technique("T1086", "PowerShell", "execution", revoked=True),
        _technique("T1064", "Scripting", "execution", x_mitre_deprecated=True),
        {"type": "relationship", "relationship_type": "revoked-by"},
    ]
    return json.dumps({"type": "bundle", "id": "bundle--x", "objects": objects}).encode()


# --- Lectura del bundle ---


def test_parse_bundle_reads_tactics_and_techniques_from_the_data():
    catalog = parse_bundle(bundle())
    assert (catalog.version, catalog.name) == ("20.1", "Enterprise ATT&CK")
    assert [t.id for t in catalog.tactics] == ["TA0002", "TA0005", "TA0006"]
    by_id = {t.id: t for t in catalog.techniques}
    assert by_id["T1110"].tactics == ("TA0006",) and not by_id["T1110"].is_subtechnique
    assert by_id["T1110.001"].is_subtechnique
    assert by_id["T1027"].tactics == ("TA0005", "TA0002")
    assert by_id["T1086"].revoked and by_id["T1064"].deprecated
    assert len(catalog.sha256) == 64


def test_parse_bundle_rejects_bad_input():
    with pytest.raises(ValueError, match="JSON"):
        parse_bundle(b"\xff no json")
    with pytest.raises(ValueError, match="bundle STIX"):
        parse_bundle(b'{"type": "report"}')
    empty = json.dumps({"type": "bundle", "objects": []}).encode()
    with pytest.raises(ValueError, match="--version"):
        parse_bundle(empty)
    with pytest.raises(ValueError, match="no contiene técnicas"):
        parse_bundle(empty, "20.1")
    with pytest.raises(ValueError, match="no 19.0"):
        parse_bundle(bundle(), "19.0")


def test_duplicate_id_keeps_the_current_object():
    data = json.loads(bundle())
    data["objects"].append(_technique("T1110", "Brute Force (old)", "execution", revoked=True))
    by_id = {t.id: t for t in parse_bundle(json.dumps(data).encode()).techniques}
    assert by_id["T1110"].name == "Brute Force" and not by_id["T1110"].revoked


# --- Con PostgreSQL ---


def _evidence(conn, tmp_path):
    store = ArtifactStore(tmp_path / "store")
    src = tmp_path / "auth.log"
    src.write_text("Failed password for root from 203.0.113.7\n", "utf-8")
    art = add_artifact(conn, store, CASE_ID, src)
    return run_tool(
        conn, store, CASE_ID, "artifact.describe", {"artifact_id": art.id}
    ).evidence_ids[0]


def test_load_is_idempotent_and_never_replaces(conn, tmp_path):
    path = tmp_path / "enterprise-attack-20.1.json"
    path.write_bytes(bundle())
    catalog, new = attack_app.load_catalog(conn, path)
    assert new and len(catalog.techniques) == 6
    assert attack_app.load_catalog(conn, path)[1] is False
    path.write_bytes(bundle() + b" ")  # mismo número de versión, otro archivo
    with pytest.raises(ValueError, match="no se reemplaza"):
        attack_app.load_catalog(conn, path)
    attack.load_catalog(conn, parse_bundle(bundle("9.0")))
    assert attack.versions(conn)[:2] == ["20.1", "9.0"]  # orden numérico, no alfabético


def test_mapping_pins_the_version_and_rejects_bad_ids(conn, tmp_path):
    with pytest.raises(LookupError, match="soc attack load"):
        attack.propose_mapping(conn, CASE_ID, "T1110", "Fuerza bruta")
    attack.load_catalog(conn, parse_bundle(bundle("19.0")))
    attack.load_catalog(conn, parse_bundle(bundle("20.1")))
    ev = _evidence(conn, tmp_path)

    first = attack_app.propose_technique(conn, CASE_ID, "t1110", "214 fallos SSH", (ev,))
    assert first.attack_version == "20.1" and first.technique_id == "T1110"
    assert first.tactic_id == "TA0006" and first.status is MappingStatus.SUPPORTED
    assert states.get(conn, CASE_ID).attack_version == "20.1"
    with pytest.raises(ValueError, match="no cambia"):
        attack.pin_version(conn, CASE_ID, "19.0")

    for tid, message in [
        ("T9999", "no existe en ATT&CK 20.1"),
        ("T1086", "revocada"),
        ("T1064", "obsoleta"),
        ("T1110", "ya está mapeada"),
    ]:
        with pytest.raises(ValueError, match=message):
            attack.propose_mapping(conn, CASE_ID, tid, "x")
    with pytest.raises(ValueError, match="no es una táctica de T1059.001"):
        attack.propose_mapping(conn, CASE_ID, "T1059.001", "x", tactic="credential-access")
    with pytest.raises(ValueError, match="no son del caso"):
        attack.propose_mapping(conn, CASE_ID, "T1027", "x", ("EV-ajena",))
    with pytest.raises(ValueError, match="justificación"):
        attack.propose_mapping(conn, CASE_ID, "T1027", "  ")

    # Varias tácticas sin elegir: queda sin táctica. Sin evidencias: solo propuesta.
    ambiguous = attack.propose_mapping(conn, CASE_ID, "T1027", "Base64 en la línea de comandos")
    assert ambiguous.tactic_id is None and ambiguous.status is MappingStatus.PROPOSED
    by_name = attack.propose_mapping(conn, CASE_ID, "T1027", "x", tactic="Defense-Evasion")
    assert by_name.tactic_id == "TA0005"

    with pytest.raises(ValueError, match="no está respaldado"):
        attack_app.confirm_technique(conn, CASE_ID, ambiguous.id, "ana")
    with pytest.raises(ValueError, match="analista"):
        attack_app.confirm_technique(conn, CASE_ID, first.id, "")
    confirmed = attack_app.confirm_technique(conn, CASE_ID, first.id, "ana")
    assert confirmed.status is MappingStatus.CONFIRMED and confirmed.confirmed_by == "ana"
    assert attack.confirm_mapping(conn, CASE_ID, first.id, "ana") == confirmed  # idempotente

    stored = {m.id: m.status for m in attack.mappings(conn, CASE_ID)}
    assert stored == {first.id: "confirmed", ambiguous.id: "proposed", by_name.id: "proposed"}
    chain = ledger.entries(conn, CASE_ID)
    types = [e.entry_type for e in chain]
    assert types.count("attack_version_pinned") == 1 and types.count("technique_mapped") == 3
    assert types.count("technique_mapping_confirmed") == 1
    assert ledger.verify_chain(chain) == []


def test_report_carries_mappings_and_blocks_invented_ones(conn, tmp_path):
    attack.load_catalog(conn, parse_bundle(bundle()))
    ev = _evidence(conn, tmp_path)
    attack.propose_mapping(conn, CASE_ID, "T1110.001", "Contraseñas probadas en serie", (ev,))
    report = build_incident_report(conn, CASE_ID)
    (mapping,) = report.mitre_attack_mapping
    assert (mapping.technique_id, mapping.tactic, mapping.attack_version, mapping.status) == (
        "T1110.001", "TA0006", "20.1", "supported",
    )  # fmt: skip

    edited = report.model_copy(deep=True)
    edited.mitre_attack_mapping = [
        mapping.model_copy(update={"status": "confirmed"}),  # el borrador no confirma
        AttackMapping(technique_id="T1086", justification="inventada", attack_version="20.1"),
    ]
    with pytest.raises(ReportValidationError) as error:
        validate_incident_report(conn, CASE_ID, edited)
    found = {(i.code, i.path) for i in error.value.issues}
    assert ("unsupported_attack_mapping", "mitre_attack_mapping[0]") in found
    assert ("unsupported_attack_mapping", "mitre_attack_mapping[1]") in found


def test_case_without_mappings_keeps_no_version(conn):
    pinned = sa.select(investigation.c.attack_version).where(investigation.c.id == CASE_ID)
    assert conn.execute(pinned).scalar_one() is None
