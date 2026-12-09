"""Analiza un PCAP o PCAPNG del caso por medio del ejecutor aislado."""

from collections import Counter

from pydantic import BaseModel, ConfigDict, Field

from vigil_investigate.pcap.models import CaptureAnalysis
from vigil_investigate.pcap.queue import CaptureStatus, PcapQueue
from vigil_investigate.tools.contract import ToolContext, ToolOutput, ToolSpec


class CaptureIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_id: str = Field(min_length=1, max_length=64)


class CaptureEvidence(BaseModel):
    artifact_id: str
    packets: int
    analysis: CaptureAnalysis


def analyze(args: CaptureIn, ctx: ToolContext) -> ToolOutput:
    with ctx.open_artifact(args.artifact_id) as source:
        try:
            result = PcapQueue().analyze(source, wait_seconds=290)
        except TimeoutError:
            return ToolOutput(status="unavailable", limitations=["Venció la espera de TShark"])
        except (OSError, RuntimeError, ValueError):
            return ToolOutput(
                status="unavailable", limitations=["Cola de TShark inaccesible o incompatible"]
            )

    if result.status != CaptureStatus.OK:
        return ToolOutput(
            status="error",
            limitations=[f"TShark devolvió {result.status.value} para la captura"],
        )

    analysis = result.analysis
    assert analysis is not None and result.packets is not None
    counts = Counter(item.kind for item in analysis.findings)
    data = CaptureEvidence(artifact_id=args.artifact_id, packets=result.packets, analysis=analysis)
    limitations = ["Contenido cifrado no inspeccionado"]
    if not (analysis.conversations or analysis.dns or analysis.http or analysis.tls):
        status = "no_results"
    elif analysis.limited:
        status = "partial"
        limitations.append("Se alcanzaron límites en " + ", ".join(analysis.limited))
    else:
        status = "ok"

    return ToolOutput(
        status=status,
        data=data,
        summary={
            "packets": data.packets,
            "findings": len(analysis.findings),
            "beaconing": counts["beaconing"],
            "anomalous_dns": counts["anomalous_dns"],
            "unusual_port": counts["unusual_port"],
            "outbound_volume": counts["outbound_volume"],
        },
        limitations=limitations,
    )


SPEC = ToolSpec(
    name="pcap.analyze",
    version="1",
    description="Extrae metadatos e indicios con referencias a tramas de una captura del caso.",
    permission="read",
    input_model=CaptureIn,
    output_model=CaptureEvidence,
    timeout_s=300,
)
