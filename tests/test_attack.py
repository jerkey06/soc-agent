"""Catálogo ATT&CK versionado y mapeos de técnicas (H3-08), con un bundle STIX sintético."""

import json

import pytest
import sqlalchemy as sa

from vigil_investigate.app import attack as attack_app
from vigil_investigate.app.cases import add_artifact, run_tool
from vigil_investigate.app.reports import build_incident_report, validate_incident_report
from vigil_investigate.core import attack, states
from vigil_investigate.core.ingest import ingest
from vigil_investigate.domain.attack import MappingStatus
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.reporting.models import AttackMapping
from vigil_investigate.reporting.validation import ReportValidationError
from vigil_investigate.storage.tables import investigation
from vigil_investigate.tools.mitre.catalog import parse_bundle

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
        "id": f"attack-pattern--{tid}",
        "name": name,
        "external_references": _ref(tid),
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases],
        "x_mitre_is_subtechnique": "." in tid,
        **extra,
    }


def _component(key, name):
    return {"type": "x-mitre-data-component", "id": f"x-mitre-data-component--{key}", "name": name}


def _analytic(key, platform, *sources):
    return {
        "type": "x-mitre-analytic",
        "id": f"x-mitre-analytic--{key}",
        "external_references": _ref(key),
        "x_mitre_platforms": [platform],
        "x_mitre_log_source_references": [
            {"x_mitre_data_component_ref": f"x-mitre-data-component--{c}", "name": n, "channel": ch}
            for c, n, ch in sources
        ],
    }


def _strategy(key, technique, *analytics, **extra):
    sid = f"x-mitre-detection-strategy--{key}"
    return [
        {"type": "x-mitre-detection-strategy", "id": sid, "external_references": _ref(key),
         "x_mitre_analytic_refs": [f"x-mitre-analytic--{a}" for a in analytics], **extra},
        {"type": "relationship", "relationship_type": "detects", "source_ref": sid,
         "target_ref": f"attack-pattern--{technique}"},
    ]  # fmt: skip


# Detection Strategies y Analytics (ATT&CK v18+), con nombres sintéticos.
DETECTION = [
    _component("auth", "User Account Authentication"),
    _component("flow", "Network Traffic Flow"),
    _component("proc", "Process Creation"),
    _component("script", "Script Execution"),
    _analytic(
        "AN0001",
        "Windows",
        ("auth", "WinEventLog:Security", "EventCode=4625"),
        ("flow", "zeek", "conn.log"),
    ),
    _analytic("AN0002", "Linux", ("auth", "auditd", "USER_AUTH")),
    _analytic(
        "AN0003",
        "Windows",
        ("script", "WinEventLog:PowerShell", "EventCode=4104"),
        ("proc", "sysmon", "1"),
    ),
    _analytic("AN0009", "Windows", ("proc", "sysmon", "1")),
    *_strategy("DET0001", "T1110", "AN0001", "AN0002"),
    *_strategy("DET0002", "T1059.001", "AN0003"),
    *_strategy("DET0009", "T1027", "AN0009", x_mitre_deprecated=True),  # se ignora
]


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
        *DETECTION,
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
    with pytest.raises(LookupError, match="vigil attack load"):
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


# --- Telemetría faltante (H3-09) ---


def test_parse_bundle_reads_log_sources_of_current_strategies():
    sources = parse_bundle(bundle()).log_sources
    assert {(x.technique_id, x.analytic_id, x.data_component, x.name, x.channel) for x in sources} == {
        ("T1110", "AN0001", "User Account Authentication", "WinEventLog:Security", "EventCode=4625"),
        ("T1110", "AN0001", "Network Traffic Flow", "zeek", "conn.log"),
        ("T1110", "AN0002", "User Account Authentication", "auditd", "USER_AUTH"),
        ("T1059.001", "AN0003", "Script Execution", "WinEventLog:PowerShell", "EventCode=4104"),
        ("T1059.001", "AN0003", "Process Creation", "sysmon", "1"),
    }  # fmt: skip
    assert {x.strategy_id for x in sources} == {"DET0001", "DET0002"}
    older = json.loads(bundle())
    older["objects"] = [o for o in older["objects"] if o not in DETECTION]
    assert parse_bundle(json.dumps(older).encode()).log_sources == ()  # anterior a v18


def test_parser_names_in_the_coverage_table_exist():
    from vigil_investigate.core.ingest import PARSERS

    assert set(attack.PARSER_COMPONENTS) <= set(PARSERS)


def test_missing_telemetry_skips_what_the_case_already_has(conn, tmp_path):
    assert attack.missing_telemetry(conn, CASE_ID) == ([], [])  # sin mapeos
    attack.load_catalog(conn, parse_bundle(bundle()))
    for tid in ("T1110", "T1059.001", "T1027"):
        attack.propose_mapping(conn, CASE_ID, tid, "x", tactic=None if tid != "T1027" else "TA0005")

    def components():
        found, limitations = attack_app.missing_telemetry(conn, CASE_ID)
        return {(x.technique_id, x.data_component): x for x in found}, limitations

    before, limitations = components()
    assert set(before) == {
        ("T1059.001", "Process Creation"),
        ("T1059.001", "Script Execution"),
        ("T1110", "Network Traffic Flow"),
        ("T1110", "User Account Authentication"),
    }
    auth = before[("T1110", "User Account Authentication")]
    assert auth.log_sources == ("WinEventLog:Security: EventCode=4625", "auditd: USER_AUTH")
    assert auth.analytics == ("AN0001", "AN0002") and auth.platforms == ("Windows", "Linux")
    assert limitations == ["ATT&CK 20.1 no trae analíticas para T1027: no se sugiere telemetría"]

    # Con eventos de autenticación en el caso, ese componente deja de sugerirse.
    store = ArtifactStore(tmp_path / "store")
    src = tmp_path / "auth.log"
    src.write_text(
        "2026-12-08T10:00:00+00:00 web01 sshd[1]: Failed password for root from 203.0.113.7 "
        "port 22 ssh2\n",
        "utf-8",
    )
    art = add_artifact(conn, store, CASE_ID, src)
    assert ingest(conn, store, CASE_ID, art.id, "linux_auth")["count"] == 1
    after, _ = components()
    assert set(after) == set(before) - {("T1110", "User Account Authentication")}
