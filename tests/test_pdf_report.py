"""Verifica la plantilla PDF con texto sintético y resultados paginados."""

from datetime import UTC, datetime, timedelta
from io import BytesIO

import pytest
from pypdf import PdfReader

from soc_agent.reporting.models import IncidentReport
from soc_agent.reporting.pdf import render_pdf

_NOW = datetime(2026, 12, 8, 12, tzinfo=UTC)
_SUSPICIOUS_TEXT = 'Muestra literal <a href="https://link.example/">enlace</a> & evidencia ágil.'
_EXPECTED = [
    ("Información del documento", "Document Information"),
    ("Resumen ejecutivo", "Executive Summary"),
    ("Clasificación del incidente", "Incident Classification"),
    ("Detalles del incidente", "Incident Details"),
    ("Activos afectados", "Affected Assets"),
    ("Indicadores de compromiso", "Indicators of Compromise"),
    ("Mapeo MITRE ATT&CK", "MITRE ATT&CK Mapping"),
    ("Línea de tiempo", "Investigation Timeline"),
    ("Hallazgos de investigación", "Investigation Findings"),
    ("Evidencias", "Evidence"),
    ("Evaluación de impacto", "Impact Assessment"),
    ("Recomendaciones", "Recommendations"),
    ("Notas de escalamiento", "Escalation Notes"),
    ("Limitaciones de la investigación", "Investigation Limitations"),
    ("Conclusión", "Conclusion"),
]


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
                "what_happened": _SUSPICIOUS_TEXT,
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


@pytest.mark.parametrize(
    "language, header, footer", [("es", "Borrador", "Página"), ("en", "Draft", "Page")]
)
def test_pdf_preserves_sections_and_evidence_in_both_languages(language, header, footer):
    pdf = render_pdf(sample_report(language))
    assert pdf.startswith(b"%PDF-")
    reader = PdfReader(BytesIO(pdf))
    assert reader.trailer["/Root"]["/Lang"] == language
    assert all(page.get("/Annots") is None for page in reader.pages)
    text = " ".join(" ".join(page.extract_text().split()) for page in reader.pages)
    lines = [line.strip() for page in reader.pages for line in page.extract_text().splitlines()]
    position = [lines.index(title[language == "en"]) for title in _EXPECTED]
    assert position == sorted(position)
    assert _SUSPICIOUS_TEXT in text
    assert "EV-EXAMPLE" in text and "b" * 64 in text
    assert "DETALLE-EXCLUSIVO-JSON" not in text
    assert "María García" in text
    assert f"{footer} 1" in text and header in text


def test_pdf_repeats_timeline_headers_and_keeps_long_row():
    reader = PdfReader(BytesIO(render_pdf(sample_report("en", 45, long=True))))
    pages = [page.extract_text() for page in reader.pages]
    assert sum("UTC time" in page for page in pages) > 1
    assert "line:45" in "".join(pages)
    assert "fin-equipo" in "".join("".join(pages).split())
    assert all(f"Page {number}" in page for number, page in enumerate(pages, 1))
