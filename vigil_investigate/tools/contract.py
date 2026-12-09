"""Contrato de herramientas (diseño técnico §4.1).

Una herramienta es una función determinista `(args, ctx) -> ToolOutput`. No conoce al LLM,
no abre la base de datos ni rutas: solo recibe argumentos validados y un contexto que le
da acceso de lectura a los artefactos de su caso. Quien la ejecuta es vigil_investigate.core.
"""

from collections.abc import Callable
from typing import TYPE_CHECKING, Any, BinaryIO, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from vigil_investigate.domain.models import ToolStatus

if TYPE_CHECKING:
    from vigil_investigate.domain.events import Event
    from vigil_investigate.domain.intel import AggregateVerdict
    from vigil_investigate.tools.ioc import Ioc
    from vigil_investigate.tools.logs.query import Cursor, QueryIn, QueryPage

Permission = Literal["read", "write", "restricted"]


class ToolSpec(BaseModel):
    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")  # p. ej. logs.query
    version: str
    description: str  # lo que verá el LLM para decidir si la usa
    permission: Permission
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    timeout_s: int = Field(gt=0, le=300)  # 5 minutos máximo (diseño técnico §10)
    sends_data_externally: bool = False


class ToolOutput(BaseModel):
    """Lo que devuelve la herramienta. data es el resultado completo y se guarda como
    evidencia; summary es lo único que verá el LLM, acotado por el ejecutor."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    status: ToolStatus
    data: BaseModel | None = None  # instancia de spec.output_model; None si no hay resultado
    summary: dict[str, Any] = {}
    limitations: list[str] = []


class ToolResult(BaseModel):
    """Lo que recibe el LLM."""

    tool_run_id: str | None
    status: ToolStatus
    evidence_ids: list[str]
    summary: dict[str, Any]
    limitations: list[str]


class ToolContext(Protocol):
    case_id: str

    def open_artifact(self, artifact_id: str) -> BinaryIO:
        """Abre un artefacto del caso en solo lectura. LookupError si no es del caso."""
        ...

    def query_logs(self, args: "QueryIn") -> "QueryPage":
        """Lee una página de eventos del caso si la herramienta tiene esa capacidad."""
        ...

    def scan_events(
        self, class_uids: frozenset[int], cursor: "Cursor | None", limit: int
    ) -> "tuple[list[Event], Cursor | None]":
        """Eventos completos de esas clases, por páginas (solo sigma.evaluate)."""
        ...

    # Capacidades de intel.lookup (H3-06); el ejecutor las da solo a esa herramienta.
    def find_ioc(self, ioc_id: str) -> "Ioc | None":
        """El IOC con ese ID entre los que extrajo ioc.extract en este caso."""
        ...

    def lookup_approved(self, ioc_id: str) -> bool:
        """Si un analista aprobó consultar fuera este IOC."""
        ...

    def intel_available(self) -> bool:
        """Si hay proveedores de inteligencia activados."""
        ...

    def reputation(self, ioc: "Ioc") -> "AggregateVerdict":
        """Consulta el IOC en los proveedores activados y agrega los veredictos."""
        ...


ToolFn = Callable[[Any, ToolContext], ToolOutput]
