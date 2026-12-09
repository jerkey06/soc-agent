"""Verifica la plantilla PDF con texto sintético y resultados paginados."""

from io import BytesIO

import pytest
from pypdf import PdfReader
from report_samples import DISPLAY_IOCS, DISPLAY_TEXT, NARRATIVE_IOCS, sample_report

from vigil_investigate.reporting.pdf import render_pdf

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


@pytest.mark.parametrize(
    "language, header, footer", [("es", "Borrador", "Página"), ("en", "Draft", "Page")]
)
def test_pdf_preserves_sections_and_evidence_in_both_languages(language, header, footer):
    pdf = render_pdf(sample_report(language))
    assert pdf.startswith(b"%PDF-")
    reader = PdfReader(BytesIO(pdf))
    assert reader.metadata.author == "VIGIL"
    assert reader.trailer["/Root"]["/Lang"] == language
    assert all(page.extract_text().splitlines()[0] == "VIGIL" for page in reader.pages)
    assert all(page.get("/Annots") is None for page in reader.pages)
    text = " ".join(" ".join(page.extract_text().split()) for page in reader.pages)
    lines = [line.strip() for page in reader.pages for line in page.extract_text().splitlines()]
    position = [lines.index(title[language == "en"]) for title in _EXPECTED]
    assert position == sorted(position)
    assert DISPLAY_TEXT in text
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


def test_pdf_defangs_narrative_and_escapes_controls():
    report = sample_report("en")
    report.conclusion.summary = NARRATIVE_IOCS + "\x01"
    original_json = report.to_json()
    reader = PdfReader(BytesIO(render_pdf(report)))
    text = " ".join(" ".join(page.extract_text().split()) for page in reader.pages)
    assert DISPLAY_IOCS + "[U+0001]" in text
    assert all(page.get("/Annots") is None for page in reader.pages)
    assert report.to_json() == original_json
