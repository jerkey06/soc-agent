"""Rótulos y valores localizados de los informes para lectura humana."""

from collections.abc import Iterator
from datetime import datetime

from vigil_investigate.reporting.models import IncidentReport

TITLES = {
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

LABELS = {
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
    "warning": ("Advertencia", "Warning"),
    "missing": ("No disponible", "Not available"),
    "empty": ("Sin registros", "No records"),
    "yes": ("Sí", "Yes"),
    "no": ("No", "No"),
}

VALUES = {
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
OUTCOMES = {
    0: ("Desconocido", "Unknown"),
    1: ("Éxito", "Success"),
    2: ("Fallo", "Failure"),
    99: ("Otro", "Other"),
}


def field_text(key: str, value: object, lang: int) -> str:
    if value is None or value == [] or value == ():
        return LABELS["missing"][lang]
    if isinstance(value, bool):
        return LABELS["yes" if value else "no"][lang]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, list | tuple):
        separator = "\n" if key == "reasons" else ", "
        return separator.join(map(str, value))
    if isinstance(value, str) and key in _ENUM_FIELDS and value in VALUES:
        return VALUES[value][lang]
    return str(value)


def warning_lines(report: IncidentReport, *, timeline: bool) -> Iterator[str]:
    label = LABELS["warning"][report.language == "en"]
    for warning in report.warnings:
        if (warning.path == "investigation_timeline") == timeline:
            yield f"{label} · {warning.detail}"
