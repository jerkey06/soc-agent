"""Renderiza el informe validado en Word."""

from io import BytesIO
from pathlib import Path

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

from vigil_investigate.branding import DESCRIPTOR, NAME, TAGLINE
from vigil_investigate.reporting.defang import defang
from vigil_investigate.reporting.docx_template import render_template, xml_text
from vigil_investigate.reporting.models import IncidentReport
from vigil_investigate.reporting.presentation import (
    LABELS,
    OUTCOMES,
    TITLES,
    VALUES,
    field_text,
    warning_lines,
)

_EVIDENCE_FIELDS = {
    "artifacts": {"__all__": {"investigation_id"}},
    "queries": {"__all__": {"investigation_id", "arguments"}},
    "results": {"__all__": {"investigation_id", "content"}},
}


class _ReportDocument:
    def __init__(self, report: IncidentReport) -> None:
        self.lang = int(report.language == "en")
        self.document = Document()
        document = self.document
        document.core_properties.author = NAME
        document.core_properties.title = TITLES["title"][self.lang]
        document.core_properties.language = report.language

        normal = document.styles["Normal"]
        normal.font.name = "Calibri"
        normal.font.size = Pt(11)
        normal.paragraph_format.line_spacing = 1.12
        normal.paragraph_format.space_after = Pt(3)
        for name, size in (("Title", 26), ("Heading 1", 15), ("Heading 2", 11)):
            style = document.styles[name]
            style.font.name = "Calibri"
            style.font.size = Pt(size)
            style.font.color.rgb = RGBColor(0, 0, 0)
            style.paragraph_format.keep_with_next = True
            if name != "Title":
                style.paragraph_format.space_before = Pt(13 if name == "Heading 1" else 7)
                style.paragraph_format.space_after = Pt(5)
        title_properties = document.styles["Title"].element.get_or_add_pPr()
        border = title_properties.find(qn("w:pBdr"))
        if border is not None:
            title_properties.remove(border)

        tag = document.styles.add_style("Report Metadata", WD_STYLE_TYPE.PARAGRAPH)
        tag.base_style = normal
        tag.font.size = Pt(10)
        tag.font.color.rgb = RGBColor.from_string("465569")
        tag.paragraph_format.keep_with_next = True

        section = document.sections[0]
        section.top_margin = Inches(0.84)
        section.bottom_margin = Inches(0.78)
        section.left_margin = section.right_margin = Inches(0.9)
        section.header.paragraphs[0].text = NAME
        footer = section.footer.paragraphs[0]
        footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        footer.add_run(f"{self._label('page')} ")
        page_number = OxmlElement("w:fldSimple")
        page_number.set(qn("w:instr"), "PAGE")
        footer._p.append(page_number)

        metadata = report.document_information
        status = field_text("report_status", metadata.report_status, self.lang)
        confidentiality = field_text("confidentiality", metadata.confidentiality, self.lang)
        document.add_paragraph(
            xml_text(defang(f"{metadata.incident_id}   •   {status}   •   {confidentiality}")),
            style="Report Metadata",
        )
        document.add_paragraph(document.core_properties.title, style="Title")

    def _label(self, key: str) -> str:
        return LABELS[key][self.lang]

    def _heading(self, key: str) -> None:
        self.document.add_heading(TITLES[key][self.lang], level=1)

    def _fields(self, values: dict, *, record: bool = False) -> None:
        for index, (key, value) in enumerate(values.items()):
            paragraph = self.document.add_paragraph()
            paragraph.add_run(self._label(key)).bold = True
            paragraph.add_run("  " + xml_text(defang(field_text(key, value, self.lang))))
            if record:
                if index == len(values) - 1:
                    paragraph.paragraph_format.space_after = Pt(8)
                else:
                    paragraph.paragraph_format.keep_with_next = True

    def _records(self, values: list[dict]) -> None:
        for value in values:
            self._fields(value, record=True)
        if not values:
            self.document.add_paragraph(self._label("empty"))

    def _timeline(self, report: IncidentReport) -> None:
        timeline = report.investigation_timeline
        for warning in warning_lines(report, timeline=True):
            self.document.add_paragraph(xml_text(defang(warning)))
        for event in timeline.events:
            zone = VALUES[event.tz_source.value][self.lang]
            outcome = OUTCOMES.get(event.status_id, OUTCOMES[0])[self.lang]
            self._fields(
                {
                    "utc": event.time_utc,
                    "time_original": f"{event.time_original} ({zone})",
                    "host_user": f"{event.host or '-'} / {event.user or '-'} ({outcome})",
                    "network": f"{event.src_ip or '-'} / {event.dst_ip or '-'}",
                    "source": f"{event.artifact_id} · {event.source_ref} · {event.parser}",
                },
                record=True,
            )
        if not timeline.events:
            self._records([])
        if timeline.next_cursor is not None:
            self._fields({"next_page": timeline.next_cursor.model_dump_json()})

    def compose(self, report: IncidentReport, values: dict) -> None:
        for key in (
            "document_information",
            "executive_summary",
            "incident_classification",
            "incident_details",
        ):
            self._heading(key)
            self._fields(values[key])
        for key in ("affected_assets", "indicators_of_compromise", "mitre_attack_mapping"):
            self._heading(key)
            self._records(values[key])
        self._heading("investigation_timeline")
        self._timeline(report)
        self._heading("investigation_findings")
        self._records(values["investigation_findings"])
        self._heading("evidence")
        self.document.add_paragraph(self._label("evidence_index"))
        for key, rows in values["evidence"].items():
            self.document.add_heading(self._label(key), level=2)
            self._records(rows)
        self._heading("impact_assessment")
        impact = values["impact_assessment"]
        if impact["confirmed"] is None:
            self._fields({"confirmed": None})
        else:
            self.document.add_heading(self._label("confirmed"), level=2)
            self._fields(impact["confirmed"])
        self._fields({"potential": impact["potential"]})
        self._heading("recommendations")
        self._records(values["recommendations"])
        self._heading("escalation_notes")
        self._fields(values["escalation_notes"])
        self._heading("investigation_limitations")
        for limitation in values["investigation_limitations"] or [self._label("empty")]:
            self.document.add_paragraph(xml_text(defang(limitation)))
        for warning in warning_lines(report, timeline=False):
            self.document.add_paragraph(xml_text(defang(warning)))
        self._heading("conclusion")
        self._fields(values["conclusion"])


def render_docx(report: IncidentReport, template: Path | None = None) -> bytes:
    """Genera Word con el diseño integrado o una plantilla institucional."""
    if template is not None:
        lang = int(report.language == "en")
        return render_template(
            template,
            {
                "report": report.model_dump(mode="json", exclude={"evidence": _EVIDENCE_FIELDS}),
                "product": {"name": NAME, "descriptor": DESCRIPTOR, "tagline": TAGLINE},
                "titles": {key: value[lang] for key, value in TITLES.items()},
                "labels": {key: value[lang] for key, value in LABELS.items()},
            },
        )
    document = _ReportDocument(report)
    document.compose(report, report.model_dump(exclude={"evidence": _EVIDENCE_FIELDS}))
    output = BytesIO()
    document.document.save(output)
    return output.getvalue()
