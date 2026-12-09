"""Herramienta intel.lookup (H3-06): reputación de IOC ya extraídos, por ID.

No acepta texto libre: solo IDs IOC-… que ioc.extract dejó como evidencia del caso, así el
LLM no puede usarla para sacar datos arbitrarios. Antes de consultar se aplican las
salvaguardas de guards.py. Nada sale si no hay proveedores activados en VIGIL_INTEL_PROVIDERS.
"""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from vigil_investigate.domain.intel import AggregateVerdict
from vigil_investigate.settings import get_env
from vigil_investigate.tools.contract import ToolContext, ToolOutput, ToolSpec
from vigil_investigate.tools.intel import IntelProvider
from vigil_investigate.tools.intel.guards import blocked, internal_suffixes, needs_approval
from vigil_investigate.tools.intel.otx import OtxProvider
from vigil_investigate.tools.intel.virustotal import VirusTotalProvider

IocId = Annotated[str, StringConstraints(pattern=r"^IOC-[0-9a-f]{16}$")]
MAX_IOCS = 5  # cada IOC puede esperar cuota y reintentos en cada proveedor


def providers_from_env() -> list[IntelProvider]:
    """Proveedores de VIGIL_INTEL_PROVIDERS (p. ej. "otx,virustotal"). Vacío: ninguno."""
    names = [n.strip().lower() for n in get_env("VIGIL_INTEL_PROVIDERS", "").split(",")]
    providers: list[IntelProvider] = []
    for name in dict.fromkeys(n for n in names if n):
        if name == "otx":
            providers.append(OtxProvider.from_env())
        elif name == "virustotal":
            vt = VirusTotalProvider.from_env()
            if vt is None:
                raise ValueError("VIGIL_INTEL_PROVIDERS incluye virustotal sin VIRUSTOTAL_API_KEY")
            providers.append(vt)
        else:
            raise ValueError(f"Proveedor de inteligencia desconocido: {name} (otx, virustotal)")
    return providers


class LookupIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ioc_ids: list[IocId] = Field(min_length=1, max_length=MAX_IOCS)

    @field_validator("ioc_ids")
    @classmethod
    def _unique(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("IDs repetidos")
        return value


class Skipped(BaseModel):
    ioc_id: str
    value: str | None
    reason: str


class LookupOut(BaseModel):
    results: list[AggregateVerdict]
    skipped: list[Skipped]


def lookup(args: LookupIn, ctx: ToolContext) -> ToolOutput:
    try:
        available = ctx.intel_available()
    except ValueError as e:  # VIGIL_INTEL_PROVIDERS mal configurado
        return ToolOutput(status="unavailable", limitations=[f"Inteligencia no configurada: {e}"])
    if not available:
        return ToolOutput(
            status="unavailable",
            limitations=["No hay proveedores de inteligencia activados (VIGIL_INTEL_PROVIDERS)"],
        )
    suffixes = internal_suffixes()
    results, skipped = [], []
    for ioc_id in args.ioc_ids:
        ioc = ctx.find_ioc(ioc_id)
        if ioc is None:
            skipped.append(
                Skipped(ioc_id=ioc_id, value=None, reason="no es un IOC extraído en este caso")
            )
            continue
        reason = blocked(ioc, suffixes)
        if reason is None and (approval := needs_approval(ioc)) and not ctx.lookup_approved(ioc_id):
            reason = f"{approval}: requiere aprobación del analista (/aprobar {ioc_id})"
        if reason is not None:
            skipped.append(Skipped(ioc_id=ioc_id, value=ioc.value, reason=reason))
            continue
        results.append(ctx.reputation(ioc))

    limitations = [f"{s.ioc_id} no se consultó: {s.reason}" for s in skipped]
    limitations += [x for r in results for x in r.limitations]
    if results:
        status = "partial" if skipped else "ok"
    else:
        status = "no_results"
    return ToolOutput(
        status=status,
        data=LookupOut(results=results, skipped=skipped),
        summary={
            "results": [
                {
                    "ioc": r.ioc_value[:120],
                    "status": r.status.value,
                    "positives": list(r.positives),
                    "discrepancy": bool(r.discrepancies),
                }
                for r in results
            ],
            "skipped": [{"ioc_id": s.ioc_id, "reason": s.reason[:120]} for s in skipped],
        },
        limitations=limitations,
    )


SPEC = ToolSpec(
    name="intel.lookup",
    version="1",
    description=(
        "Consulta la reputación de IOC ya extraídos con ioc.extract, por su ID (IOC-…), en "
        "los proveedores de inteligencia activados. Devuelve el estado agregado (corroborated, "
        "suspicious, no_detections, unknown, unverified). Las IP no públicas y los dominios "
        "internos nunca se consultan; las URL con parámetros necesitan aprobación del analista."
    ),
    permission="read",
    input_model=LookupIn,
    output_model=LookupOut,
    timeout_s=300,
    sends_data_externally=True,
)
