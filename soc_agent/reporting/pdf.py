"""Plantilla PDF del informe de investigación validado."""

from collections.abc import Iterable
from datetime import datetime
from functools import cache
from html import escape
from importlib.resources import as_file, files
from io import BytesIO
from unicodedata import normalize

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    Flowable,
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    TableStyle,
)
from reportlab.platypus.doctemplate import LayoutError

from soc_agent.reporting.models import IncidentReport

_TITLES = {
    "title": ("Informe de investigación de incidentes", "Incident Investigation Report"),
    "document_information": ("Información del documento", "Document Information"),
    "executive_summary": ("Resumen ejecutivo", "Executive Summary"),
    "incident_classification": ("Clasificación del incidente", "Incident Classification"),
    "incident_details": ("Detalles del incidente", "Incident Details"),
    "affected_assets": ("Activos afectados", "Affected Assets"),
    "indicators_of_compromise": ("Indicadores de compromiso", "Indicators of Compromise"),
    "mitre_attack_mapping": ("Mapeo MITRE ATT&CK", "MITRE ATT&CK Mapping"),
    "investigation_timeline": ("Línea de tiempo", "Investigation Timeline"),
    "investigation_findings": ("Hallazgos de investigación", "Investigation Findings"),
    "evidence": ("Evidencias", "Evidence"),
    "impact_assessment": ("Evaluación de impacto", "Impact Assessment"),
    "recommendations": ("Recomendaciones", "Recommendations"),
    "escalation_notes": ("Notas de escalamiento", "Escalation Notes"),
    "investigation_limitations": ("Limitaciones de la investigación", "Investigation Limitations"),
    "conclusion": ("Conclusión", "Conclusion"),
}

_LABELS = {
    "incident_id": ("Incidente", "Incident"),
    "report_id": ("Informe", "Report"),
    "generated_at": ("Fecha de generación", "Generated at"),
    "confidentiality": ("Confidencialidad", "Confidentiality"),
    "responsible_analyst": ("Analista responsable", "Responsible analyst"),
    "report_status": ("Estado del informe", "Report status"),
    "incident_state": ("Estado del incidente", "Incident state"),
    "what_happened": ("Qué ocurrió", "What happened"),
    "what_was_detected": ("Qué se detectó", "What was detected"),
    "affected_assets": ("Activos afectados", "Affected assets"),
    "potential_impact": ("Impacto potencial", "Potential impact"),
    "investigation_status": ("Estado de la investigación", "Investigation status"),
    "category": ("Categoría", "Category"),
    "severity": ("Severidad", "Severity"),
    "priority": ("Prioridad", "Priority"),
    "state": ("Estado", "State"),
    "classification": ("Clasificación", "Classification"),
    "confidence": ("Confianza", "Confidence"),
    "rule": ("Regla", "Rule"),
    "decision_ledger_seq": ("Entrada de decisión en el ledger", "Decision ledger entry"),
    "detected_at": ("Fecha de detección", "Detected at"),
    "estimated_start_at": ("Inicio estimado", "Estimated start"),
    "alert_received_at": ("Alerta recibida", "Alert received"),
    "detection_source": ("Fuente de detección", "Detection source"),
    "system": ("Sistema", "System"),
    "affected_user": ("Usuario afectado", "Affected user"),
    "identifier": ("Activo", "Asset"),
    "criticality": ("Criticidad", "Criticality"),
    "kind": ("Tipo", "Kind"),
    "value": ("Valor", "Value"),
    "source": ("Origen", "Source"),
    "context": ("Contexto", "Context"),
    "evidence_ids": ("Referencias de evidencia", "Evidence references"),
    "technique_id": ("Técnica", "Technique"),
    "tactic": ("Táctica", "Tactic"),
    "justification": ("Justificación", "Justification"),
    "attack_version": ("Versión de ATT&CK", "ATT&CK version"),
    "status": ("Estado", "Status"),
    "claim": ("Hallazgo", "Finding"),
    "entities": ("Entidades", "Entities"),
    "ledger_seq": ("Entrada del ledger", "Ledger entry"),
    "id": ("ID", "ID"),
    "name": ("Archivo", "File"),
    "sha256": ("SHA-256", "SHA-256"),
    "size_bytes": ("Tamaño en bytes", "Size in bytes"),
    "media_type": ("Tipo de archivo", "Media type"),
    "added_at": ("Incorporado", "Added at"),
    "tool_name": ("Herramienta", "Tool"),
    "tool_version": ("Versión", "Version"),
    "started_at": ("Inicio", "Start"),
    "finished_at": ("Fin", "End"),
    "tool_run_id": ("Ejecución asociada", "Related tool run"),
    "created_at": ("Registrado", "Recorded"),
    "level": ("Nivel", "Level"),
    "potential": ("Impacto potencial", "Potential impact"),
    "action": ("Acción", "Action"),
    "recommended": ("Escalamiento recomendado", "Escalation recommended"),
    "reasons": ("Motivos", "Reasons"),
    "analyst_note": ("Nota del analista", "Analyst note"),
    "summary": ("Resumen", "Summary"),
    "utc": ("Hora UTC", "UTC time"),
    "host_user": ("Equipo / usuario", "Host / user"),
    "network": ("IP origen / destino", "Source / destination IP"),
    "time_original": ("Hora original", "Original time"),
    "next_page": ("Cursor para continuar la línea de tiempo", "Timeline continuation cursor"),
    "confirmed": ("Impacto confirmado", "Confirmed impact"),
    "page": ("Página", "Page"),
    "artifacts": ("Archivos originales", "Original files"),
    "queries": ("Consultas", "Queries"),
    "results": ("Resultados", "Results"),
    "evidence_index": (
        "El JSON del caso contiene el detalle estructurado de las evidencias.",
        "The case JSON contains the structured evidence details.",
    ),
    "missing": ("No disponible", "Not available"),
    "empty": ("Sin registros", "No records"),
    "yes": ("Sí", "Yes"),
    "no": ("No", "No"),
}

_VALUES = {
    "draft": ("Borrador", "Draft"),
    "public": ("Público", "Public"),
    "internal": ("Interno", "Internal"),
    "confidential": ("Confidencial", "Confidential"),
    "restricted": ("Restringido", "Restricted"),
    "RECIBIDA": ("Recibida", "Received"),
    "PLANIFICADA": ("Planificada", "Planned"),
    "RECOLECTANDO": ("Recolectando", "Collecting"),
    "ESPERANDO_ANALISTA": ("Esperando al analista", "Waiting for analyst"),
    "ANALIZADA": ("Analizada", "Analyzed"),
    "EN_REVISION": ("En revisión", "In review"),
    "CERRADA": ("Cerrada", "Closed"),
    "ESCALADA": ("Escalada", "Escalated"),
    "true_positive": ("Positivo verdadero", "True positive"),
    "benign_true_positive": ("Positivo verdadero benigno", "Benign true positive"),
    "false_positive": ("Falso positivo", "False positive"),
    "inconclusive": ("Inconcluso", "Inconclusive"),
    "critical": ("Crítico", "Critical"),
    "high": ("Alto", "High"),
    "medium": ("Medio", "Medium"),
    "low": ("Bajo", "Low"),
    "observed": ("Observado", "Observed"),
    "inferred": ("Inferido", "Inferred"),
    "hypothesis": ("Hipótesis", "Hypothesis"),
    "ok": ("Correcto", "Completed"),
    "partial": ("Parcial", "Partial"),
    "no_results": ("Sin resultados", "No results"),
    "unavailable": ("No disponible", "Unavailable"),
    "error": ("Error", "Error"),
    "explicit": ("Zona explícita", "Explicit zone"),
    "configured": ("Zona configurada", "Configured zone"),
    "assumed": ("UTC supuesto", "Assumed UTC"),
    "none": ("Ninguno", "None"),
    "limited": ("Limitado", "Limited"),
    "material": ("Significativo", "Material"),
    "severe": ("Grave", "Severe"),
    "proposed": ("Propuesto", "Proposed"),
    "supported": ("Respaldado", "Supported"),
    "confirmed": ("Confirmado", "Confirmed"),
}

_ENUM_FIELDS = {
    "report_status",
    "confidentiality",
    "incident_state",
    "investigation_status",
    "state",
    "classification",
    "confidence",
    "severity",
    "criticality",
    "kind",
    "status",
    "level",
}
_OUTCOMES = {
    0: ("Desconocido", "Unknown"),
    1: ("Éxito", "Success"),
    2: ("Fallo", "Failure"),
    99: ("Otro", "Other"),
}
_INK = colors.HexColor("#1c2935")
_TEAL = colors.HexColor("#125b63")
_MUTED = colors.HexColor("#516170")
_RULE = colors.HexColor("#d7dee4")
_PANEL = colors.HexColor("#eff4f7")
_FONT = "SocReportSans"
_BOLD = "SocReportSans-Bold"
_MARGIN = 44


@cache
def _font_chars() -> frozenset[int]:
    allowed = None
    for name, filename in ((_FONT, "Vera.ttf"), (_BOLD, "VeraBd.ttf")):
        resource = files("reportlab").joinpath("fonts", filename)
        with as_file(resource) as path:
            font = TTFont(name, str(path))
        pdfmetrics.registerFont(font)
        chars = frozenset(font.face.charToGlyph)
        allowed = chars if allowed is None else allowed & chars
    pdfmetrics.registerFontFamily(_FONT, normal=_FONT, bold=_BOLD)
    return allowed or frozenset()


class _Page:
    def __init__(self, report: IncidentReport) -> None:
        self.lang = int(report.language == "en")
        self.chars = _font_chars()
        self.confidentiality = self._value(
            "confidentiality", report.document_information.confidentiality
        )
        self.draft = self._value("report_status", report.document_information.report_status)
        self.story: list[Flowable] = []
        self.body = ParagraphStyle(
            "Body", fontName=_FONT, fontSize=9.5, leading=14, textColor=_INK, spaceAfter=3
        )
        self.title = ParagraphStyle(
            "Title",
            parent=self.body,
            fontName=_BOLD,
            fontSize=25,
            leading=30,
            spaceAfter=17,
            keepWithNext=True,
        )
        self.section = ParagraphStyle(
            "Section",
            parent=self.body,
            fontName=_BOLD,
            fontSize=13,
            leading=19,
            textColor=_TEAL,
            spaceBefore=12,
            spaceAfter=6,
            keepWithNext=True,
        )
        self.group = ParagraphStyle(
            "Group", parent=self.body, fontName=_BOLD, spaceBefore=8, keepWithNext=True
        )
        self.cell = ParagraphStyle("Cell", parent=self.body, fontSize=8.3, leading=12, spaceAfter=0)

    def plain(self, text: str) -> str:
        text = normalize("NFC", text).replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
        return "".join(
            c if c == "\n" or (c.isprintable() and ord(c) in self.chars) else f"[U+{ord(c):04X}]"
            for c in text
        )

    def _markup(self, text: str) -> str:
        return escape(self.plain(text)).replace("\n", "<br/>")

    def _label(self, key: str) -> str:
        return _LABELS[key][self.lang]

    def _value(self, key: str, value: object) -> str:
        if value is None or value == [] or value == ():
            return self._label("missing")
        if isinstance(value, bool):
            return self._label("yes" if value else "no")
        if isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, list | tuple):
            sep = "\n" if key == "reasons" else ", "
            return sep.join(map(str, value))
        if isinstance(value, str) and key in _ENUM_FIELDS and value in _VALUES:
            return _VALUES[value][self.lang]
        return str(value)

    def _heading(self, key: str) -> None:
        self.story.append(Paragraph(self._markup(_TITLES[key][self.lang]), self.section))

    def _fields(self, values: dict, *, keep_record: bool = False) -> None:
        for number, (key, value) in enumerate(values.items(), 1):
            label = self._markup(self._label(key))
            field = Paragraph(f"<b>{label}</b>  {self._markup(self._value(key, value))}", self.body)
            field.keepWithNext = keep_record and number < len(values)
            self.story.append(field)

    def _records(self, values: Iterable[dict]) -> None:
        found = False
        for item in values:
            if found:
                self.story.append(Spacer(1, 7))
            self._fields(item, keep_record=True)
            found = True
        if not found:
            self.story.append(Paragraph(self._label("empty"), self.body))

    def _timeline(self, report: IncidentReport) -> None:
        timeline = report.investigation_timeline
        self._heading("investigation_timeline")
        if not timeline.events:
            self._records([])
            return

        labels = ("utc", "host_user", "network", "source")
        rows = [
            [Paragraph(f"<b>{self._markup(self._label(key))}</b>", self.cell) for key in labels]
        ]
        for event in timeline.events:
            zone = _VALUES[event.tz_source.value][self.lang]
            outcome = _OUTCOMES.get(event.status_id, _OUTCOMES[0])[self.lang]
            utc = f"{self._value('utc', event.time_utc)}\n{event.time_original}\n{zone}"
            actors = "\n".join((event.host or "-", event.user or "-", outcome))
            network = "\n".join(
                str(ip) if ip is not None else "-" for ip in (event.src_ip, event.dst_ip)
            )
            source = f"{event.artifact_id}\n{event.source_ref}\n{event.parser}"
            rows.append(
                [
                    Paragraph(self._markup(cell), self.cell)
                    for cell in (utc, actors, network, source)
                ]
            )

        table = LongTable(
            rows,
            colWidths=(146, 96, 106, 152),
            repeatRows=1,
            splitByRow=0,
            splitInRow=1,
            hAlign="LEFT",
        )
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _PANEL),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.35, _RULE),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        self.story.append(table)
        if timeline.next_cursor is not None:
            self.story.append(Spacer(1, 6))
            self._fields({"next_page": timeline.next_cursor.model_dump_json()})

    def compose(self, report: IncidentReport) -> None:
        values = report.model_dump()
        self.story.append(Paragraph(self._markup(_TITLES["title"][self.lang]), self.title))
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
        self._timeline(report)
        self._heading("investigation_findings")
        self._records(values["investigation_findings"])
        self._heading("evidence")
        self.story.append(Paragraph(self._label("evidence_index"), self.body))
        for key, excluded in (
            ("artifacts", {"investigation_id"}),
            ("queries", {"investigation_id", "arguments"}),
            ("results", {"investigation_id", "content"}),
        ):
            self.story.append(Paragraph(self._label(key), self.group))
            self._records(
                {field: value for field, value in row.items() if field not in excluded}
                for row in values["evidence"][key]
            )
        self._heading("impact_assessment")
        impact = values["impact_assessment"]
        if impact["confirmed"] is None:
            self._fields({"confirmed": None})
        else:
            self.story.append(Paragraph(self._label("confirmed"), self.group))
            self._fields(impact["confirmed"])
        self._fields({"potential": impact["potential"]})
        self._heading("recommendations")
        self._records(values["recommendations"])
        self._heading("escalation_notes")
        self._fields(values["escalation_notes"])
        self._heading("investigation_limitations")
        for text in values["investigation_limitations"] or [self._label("empty")]:
            self.story.append(Paragraph(self._markup(text), self.body))
        self._heading("conclusion")
        self._fields(values["conclusion"])

    def adorn(self, canvas: Canvas, doc: SimpleDocTemplate) -> None:
        width, height = doc.pagesize
        canvas.saveState()
        canvas.setStrokeColor(_RULE)
        canvas.line(_MARGIN, height - 43, width - _MARGIN, height - 43)
        canvas.line(_MARGIN, 38, width - _MARGIN, 38)
        canvas.setFillColor(_TEAL)
        canvas.setFont(_BOLD, 9)
        canvas.drawString(_MARGIN, height - 33, "SOC AGENT")
        canvas.setFont(_FONT, 9)
        canvas.setFillColor(_MUTED)
        canvas.drawRightString(
            width - _MARGIN, height - 33, f"{self.draft}  |  {self.confidentiality}"
        )
        canvas.drawRightString(width - _MARGIN, 25, f"{self._label('page')} {doc.page}")
        canvas.restoreState()


def render_pdf(report: IncidentReport) -> bytes:
    """Genera el PDF de un borrador ya validado por la aplicación."""
    page = _Page(report)
    page.compose(report)
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        topMargin=52,
        bottomMargin=48,
        leftMargin=_MARGIN,
        rightMargin=_MARGIN,
        title=_TITLES["title"][page.lang],
        author="SOC Agent",
        lang=report.language,
    )
    try:
        doc.build(
            page.story,
            onFirstPage=page.adorn,
            onLaterPages=page.adorn,
        )
    except LayoutError as exc:
        raise ValueError("El contenido del informe no cabe en la plantilla PDF") from exc
    return buffer.getvalue()
