"""Compara las marcas originales con la cronología UTC de la página visible."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from itertools import pairwise

from vigil_investigate.domain.events import TzSource
from vigil_investigate.reporting.models import ReportLanguage, ReportWarning
from vigil_investigate.tools.logs import linux_auth, web_access
from vigil_investigate.tools.logs.query import LogMatch

_PATH = "investigation_timeline"
_DAY = timedelta(days=1)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MESSAGES = {
    "timeline_order": (
        "Los eventos de esta página están fuera de orden por hora UTC e ID.",
        "Events on this page are out of order by UTC time and ID.",
    ),
    "timestamp_mismatch": (
        "La hora original y la hora UTC normalizada discrepan en {ref}.",
        "The original time and normalized UTC time disagree at {ref}.",
    ),
    "source_time_uncertainty": (
        "Zona desconocida en {sources}. Se supuso UTC y el orden relativo entre fuentes es incierto.",
        "Time zone unknown in {sources}. UTC was assumed and the relative order across sources is uncertain.",
    ),
    "source_offset_difference": (
        "Desfases horarios distintos entre fuentes ({sources}). La comparación usa UTC.",
        "Sources use different time zone offsets ({sources}). Comparison uses UTC.",
    ),
}


def _year_near_utc(original: str, utc: datetime) -> datetime | None:
    # BSD no guarda el año. El desfase puede cruzar diciembre o enero.
    naive_utc = utc.replace(tzinfo=None)
    for year in (utc.year, utc.year - 1, utc.year + 1):
        try:
            value = linux_auth.parse_bsd_time(original, year)
        except ValueError:
            continue
        if abs(value - naive_utc) < _DAY:
            return value
    return None


def _original_time(item: LogMatch) -> datetime | None:
    text = item.time_original.strip()
    parser = item.parser.split("@", 1)[0]
    try:
        if parser == web_access.NAME:
            return web_access.parse_time(text)
        if parser == "linux_auth" and len(text) <= 20 and text.isascii() and text.isdecimal():
            return _EPOCH + timedelta(microseconds=int(text))
        if len(text) >= 16 and text[10] in "Tt ":
            return datetime.fromisoformat(text)
        if parser == "linux_auth" and item.tz_source == TzSource.CONFIGURED:
            return _year_near_utc(text, item.time_utc)
    except (ValueError, OverflowError):
        return None
    return None


def _offset_label(delta: timedelta) -> str:
    sign = "-" if delta < timedelta() else "+"
    minutes, seconds = divmod(int(abs(delta).total_seconds()), 60)
    hours, minutes = divmod(minutes, 60)
    suffix = f":{seconds:02}" if seconds else ""
    return f"UTC{sign}{hours:02}:{minutes:02}{suffix}"


def timeline_warnings(events: list[LogMatch], language: ReportLanguage) -> list[ReportWarning]:
    """Marca desacuerdos y desfases observables en una página sin alterar sus eventos."""
    warnings = []
    lang = int(language == "en")

    def add(code: str, **details: str) -> None:
        warnings.append(
            ReportWarning(code=code, path=_PATH, detail=_MESSAGES[code][lang].format(**details))
        )

    if any((a.time_utc, a.id) > (b.time_utc, b.id) for a, b in pairwise(events)):
        add("timeline_order")

    offsets = defaultdict(set)
    assumed = set()
    sources = {item.artifact_id for item in events}
    for item in events:
        if item.tz_source == TzSource.ASSUMED:
            assumed.add(item.artifact_id)
            continue
        original = _original_time(item)
        if original is None:
            continue
        offset = original.utcoffset()
        if offset is None and item.tz_source == TzSource.CONFIGURED:
            offset = original - item.time_utc.replace(tzinfo=None)
            if abs(offset) < _DAY:
                offsets[item.artifact_id].add(offset)
                continue
        elif offset is None:
            continue
        elif original == item.time_utc:
            offsets[item.artifact_id].add(offset)
            continue
        add("timestamp_mismatch", ref=f"{item.artifact_id}:{item.source_ref}")

    if len(sources) > 1 and assumed:
        add("source_time_uncertainty", sources=", ".join(sorted(assumed)))
    if len({frozenset(deltas) for deltas in offsets.values()}) > 1:
        add(
            "source_offset_difference",
            sources=", ".join(
                f"{source} {' / '.join(_offset_label(delta) for delta in sorted(deltas))}"
                for source, deltas in sorted(offsets.items())
            ),
        )
    return warnings
