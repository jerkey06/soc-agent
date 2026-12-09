"""Línea de tiempo de solo lectura sobre los eventos normalizados del caso."""

from pydantic import Field
from sqlalchemy.engine import Connection

from vigil_investigate.core import states
from vigil_investigate.core.events import query_events
from vigil_investigate.reporting.chronology import timeline_warnings
from vigil_investigate.reporting.models import ReportWarning
from vigil_investigate.tools.logs.query import SPEC, Cursor, QueryIn, QueryPage


class TimelinePage(QueryPage):
    case_id: str
    warnings: list[ReportWarning] = Field(default_factory=list)


def case_timeline(
    conn: Connection, case_id: str, *, limit: int = 50, cursor: str | None = None
) -> TimelinePage:
    """Devuelve una página por hora UTC e ID, con la marca de tiempo de la fuente."""
    args = QueryIn(
        limit=limit, cursor=Cursor.model_validate_json(cursor) if cursor is not None else None
    )
    states.get(conn, case_id)
    page = query_events(conn, case_id, args, SPEC.timeout_s)
    return TimelinePage(
        case_id=case_id,
        events=page.events,
        next_cursor=page.next_cursor,
        warnings=timeline_warnings(page.events, "es"),
    )
