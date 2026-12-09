"""Esquema y carga de definiciones de playbooks YAML."""

from typing import Annotated

import yaml
from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator
from pydantic_core import PydanticCustomError
from yaml.events import AliasEvent
from yaml.nodes import MappingNode

from vigil_investigate.playbooks.conditions import Condition, parse_condition

Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
FactPath = Annotated[str, Field(pattern=r"^[a-zA-Z_][\w-]*(\.[a-zA-Z_][\w-]*)*$", max_length=256)]
Scalar = str | int | bool | None

# Capacidades defensivas aprobadas para este motor, aun si se registran otras herramientas.
LOCAL_TOOLS = frozenset(
    {"artifact.describe", "email.analyze", "logs.query", "pcap.analyze", "sigma.evaluate"}
)
_RECORD_TOOLS = frozenset({"logs.query", "pcap.analyze"})


class FactRef(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    from_fact: FactPath


class StepRef(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    from_step: FactPath


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Identifier
    tool: str
    required: bool = True
    requires_records: bool = False
    model_selectable: bool = False
    args: dict[str, FactRef | StepRef | JsonValue] = Field(default_factory=dict, max_length=32)
    when: Condition | None = None

    @field_validator("when", mode="before")
    @classmethod
    def _parse_when(cls, value):
        return None if value is None else parse_condition(value)

    @field_validator("tool")
    @classmethod
    def _local_tool(cls, name: str) -> str:
        if name not in LOCAL_TOOLS:
            raise ValueError(f"Herramienta no autorizada para playbooks: {name}")
        return name

    @field_validator("args", mode="before")
    @classmethod
    def _refs(cls, values):
        if not isinstance(values, dict):
            return values
        args = {}
        for key, value in values.items():
            if isinstance(value, dict):
                if "from_fact" in value:
                    value = FactRef.model_validate(value)
                elif "from_step" in value:
                    value = StepRef.model_validate(value)
            args[key] = value
        return args

    @model_validator(mode="after")
    def _validate_step(self) -> "Step":
        if self.required and self.model_selectable:
            raise ValueError("Un paso seleccionable por el modelo debe ser opcional")
        if self.requires_records and (not self.required or self.tool not in _RECORD_TOOLS):
            raise ValueError("requires_records exige un paso obligatorio que devuelva registros")
        return self


class Playbook(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Identifier
    version: int = Field(strict=True, ge=1, le=2**31 - 1)
    activation: dict[FactPath, Scalar] = Field(default_factory=dict, max_length=20)
    required_data: tuple[FactPath, ...] = Field(default=(), max_length=30)
    steps: tuple[Step, ...] = Field(min_length=1, max_length=30)
    escalate_if: tuple[Condition, ...] = Field(default=(), max_length=20)

    @field_validator("escalate_if", mode="before")
    @classmethod
    def _parse_escalation(cls, values):
        if not isinstance(values, list):
            raise PydanticCustomError(
                "conditions_list", "escalate_if debe ser una lista de condiciones"
            )
        return tuple(parse_condition(value) for value in values)

    @model_validator(mode="after")
    def _validate_ids(self) -> "Playbook":
        ids = {step.id for step in self.steps}
        if len(ids) != len(self.steps) or "facts" in ids:
            raise ValueError("Los IDs de los pasos deben ser únicos y distintos de facts")
        prior = set()
        for step in self.steps:
            for ref in step.args.values():
                if isinstance(ref, StepRef) and ref.from_step.partition(".")[0] not in prior:
                    raise ValueError(
                        f"{step.id} debe referenciar un paso anterior: {ref.from_step}"
                    )
            prior.add(step.id)
        return self


class StepSelection(BaseModel):
    """Salida estructurada opcional del modelo, limitada a IDs declarados."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    step_ids: tuple[Identifier, ...] = Field(max_length=30)


class _Loader(yaml.SafeLoader):
    depth = 0

    def compose_node(self, parent, index):
        if self.check_event(AliasEvent) or self.depth >= 20:
            raise yaml.YAMLError("No se permiten alias ni más de 20 niveles en un playbook")
        self.depth += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        if isinstance(node, MappingNode):
            keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
            if any(not isinstance(key, str) for key in keys) or len(keys) != len(set(keys)):
                raise yaml.YAMLError("Las claves YAML deben ser texto y no pueden repetirse")
        return super().construct_mapping(node, deep=deep)


def load_playbook(source: str) -> Playbook:
    if len(source.encode("utf-8")) > 64 * 1024:
        raise ValueError("El playbook supera 64 KiB")
    try:
        data = yaml.load(source, Loader=_Loader)
    except yaml.YAMLError as exc:
        raise ValueError("El playbook contiene YAML inválido o no admitido") from exc
    return Playbook.model_validate(data)
