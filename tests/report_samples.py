"""Informe sintético compartido por las pruebas de PDF y DOCX."""

from datetime import UTC, datetime, timedelta

from vigil_investigate.reporting.models import IncidentReport

_NOW = datetime(2026, 12, 8, 12, tzinfo=UTC)
SUSPICIOUS_TEXT = 'Muestra literal <a href="https://link.example/">enlace</a> & evidencia ágil.'
DISPLAY_TEXT = SUSPICIOUS_TEXT.replace("https://link.example", "hxxps://link[.]example")

NARRATIVE_IOCS = "Contactar ana+soc@correo.example y revisar [2001:db8::7] & <b>texto</b>."
DISPLAY_IOCS = "Contactar ana+soc[@]correo[.]example y revisar [2001[:]db8[:][:]7] & <b>texto</b>."


def sample_report(language, events=1, *, long=False):
    events = [
        {
            "id": number,
            "artifact_id": "ART-EXAMPLE",
            "source_ref": f"line:{number}",
            "parser": "web_access@1",
            "time_utc": _NOW + timedelta(seconds=number),
            "time_original": "08/Dec/2026:12:00:00 +0000",
            "tz_source": "explicit",
            "class_uid": 4002,
            "activity_id": 3,
            "status_id": 1,
            "host": "app.example",
            "user": "analista-sintética",
            "src_ip": "192.0.2.7",
            "dst_ip": "198.51.100.9",
        }
        for number in range(1, events + 1)
    ]
    if long and events:
        events[len(events) // 2]["host"] = "equipo-" + "largo" * 700 + "-fin-equipo"
    return IncidentReport.model_validate(
        {
            "language": language,
            "document_information": {
                "incident_id": "INC-SYNTHETIC",
                "report_id": "RPT-SYNTHETIC",
                "generated_at": _NOW,
                "confidentiality": "internal",
                "incident_state": "ANALIZADA",
                "responsible_analyst": "María García",
            },
            "executive_summary": {
                "what_happened": SUSPICIOUS_TEXT,
                "what_was_detected": "Tráfico de prueba",
                "affected_assets": ["app.example"],
                "potential_impact": None,
                "investigation_status": "ANALIZADA",
            },
            "incident_classification": {
                "category": "synthetic",
                "severity": "medium",
                "priority": None,
                "state": "ANALIZADA",
                "classification": "inconclusive",
                "confidence": "low",
            },
            "incident_details": {
                "detected_at": _NOW,
                "estimated_start_at": None,
                "alert_received_at": _NOW,
                "detection_source": "Registro sintético",
                "system": "app.example",
                "affected_user": None,
            },
            "affected_assets": [{"identifier": "app.example", "criticality": "medium"}],
            "indicators_of_compromise": [
                {
                    "kind": "ip",
                    "value": "192.0.2.7",
                    "source": "ART-EXAMPLE",
                    "evidence_ids": ["EV-EXAMPLE"],
                },
            ],
            "mitre_attack_mapping": [],
            "investigation_timeline": {
                "events": events,
                "next_cursor": {"time_utc": events[-1]["time_utc"], "id": events[-1]["id"]}
                if events
                else None,
            },
            "investigation_findings": [
                {
                    "claim": "Consulta documentada en el original.",
                    "kind": "observed",
                    "evidence_ids": ["EV-EXAMPLE"],
                    "entities": [],
                    "ledger_seq": 8,
                }
            ],
            "evidence": {
                "artifacts": [
                    {
                        "id": "ART-EXAMPLE",
                        "investigation_id": "INC-SYNTHETIC",
                        "sha256": "a" * 64,
                        "name": "captura & señal.pcap",
                        "size_bytes": 128,
                        "media_type": "application/octet-stream",
                        "added_at": _NOW,
                    }
                ],
                "queries": [
                    {
                        "id": "TR-EXAMPLE",
                        "investigation_id": "INC-SYNTHETIC",
                        "tool_name": "logs.query",
                        "tool_version": "1",
                        "arguments": {},
                        "status": "ok",
                        "started_at": _NOW,
                    }
                ],
                "results": [
                    {
                        "id": "EV-EXAMPLE",
                        "investigation_id": "INC-SYNTHETIC",
                        "tool_run_id": "TR-EXAMPLE",
                        "kind": "logs.query.output",
                        "content": {"sample": "DETALLE-EXCLUSIVO-JSON"},
                        "sha256": "b" * 64,
                        "created_at": _NOW,
                    }
                ],
            },
            "impact_assessment": {"confirmed": None, "potential": None},
            "recommendations": [{"action": "Revisar los registros disponibles", "priority": None}],
            "escalation_notes": {"recommended": False, "reasons": [], "analyst_note": None},
            "investigation_limitations": ["El ejemplo utiliza datos sintéticos."],
            "conclusion": {"classification": "inconclusive", "summary": "Informe de muestra."},
        }
    )
