"""Esquema relacional del caso. Las migraciones de Alembic deben coincidir con esto (alembic check)."""

from enum import StrEnum

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import INET, JSONB

from soc_agent.domain.events import TzSource
from soc_agent.domain.intel import IntelVerdict
from soc_agent.domain.models import (
    Classification,
    Confidence,
    DataPolicy,
    InvestigationState,
    Severity,
    ToolStatus,
)

metadata = sa.MetaData(
    naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_name)s",
        "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "pk": "pk_%(table_name)s",
    }
)


def _enum(cls: type[StrEnum], name: str) -> sa.Enum:
    # VARCHAR + CHECK en lugar de ENUM nativo: añadir valores no exige migraciones delicadas.
    return sa.Enum(
        cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=32,
        values_callable=lambda e: [m.value for m in e],
    )


def _ts(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _case_fk() -> sa.Column:
    return sa.Column(
        "investigation_id", sa.ForeignKey("investigation.id"), nullable=False, index=True
    )


# Número de caso: INC-00001, INC-00002… (core.states.create).
investigation_seq = sa.Sequence("investigation_seq", metadata=metadata)

investigation = sa.Table(
    "investigation",
    metadata,
    sa.Column("id", sa.String(32), primary_key=True),
    sa.Column("state", _enum(InvestigationState, "investigation_state"), nullable=False),
    sa.Column("playbook_id", sa.String(64)),
    sa.Column("playbook_version", sa.Integer),
    sa.Column("classification", _enum(Classification, "classification")),
    sa.Column("confidence", _enum(Confidence, "confidence")),
    sa.Column("severity", _enum(Severity, "severity")),
    sa.Column("analyst", sa.String(128)),
    sa.Column(
        "data_policy",
        _enum(DataPolicy, "data_policy"),
        nullable=False,
        server_default=DataPolicy.LOCAL.value,  # lo seguro: nada sale sin autorización
    ),
    _ts("created_at"),
    _ts("updated_at"),
)

alert = sa.Table(
    "alert",
    metadata,
    sa.Column("id", sa.String(64), primary_key=True),
    _case_fk(),
    sa.Column("source", sa.String(128), nullable=False),
    sa.Column("rule", sa.String(256)),
    sa.Column("payload", JSONB, nullable=False),
    _ts("received_at"),
)

artifact = sa.Table(
    "artifact",
    metadata,
    sa.Column("id", sa.String(64), primary_key=True),
    _case_fk(),
    sa.Column("sha256", sa.CHAR(64), nullable=False),
    sa.Column("name", sa.Text, nullable=False),
    sa.Column("size_bytes", sa.BigInteger, nullable=False),
    sa.Column("media_type", sa.String(128), nullable=False),
    _ts("added_at"),
    sa.UniqueConstraint("investigation_id", "sha256", name="uq_artifact_case_sha256"),
)

tool_run = sa.Table(
    "tool_run",
    metadata,
    sa.Column("id", sa.String(64), primary_key=True),
    _case_fk(),
    sa.Column("tool_name", sa.String(64), nullable=False),
    sa.Column("tool_version", sa.String(32), nullable=False),
    sa.Column("arguments", JSONB, nullable=False),
    sa.Column("status", _enum(ToolStatus, "tool_status")),
    _ts("started_at"),
    _ts("finished_at", nullable=True),
)

evidence = sa.Table(
    "evidence",
    metadata,
    sa.Column("id", sa.String(64), primary_key=True),
    _case_fk(),
    sa.Column("tool_run_id", sa.ForeignKey("tool_run.id"), nullable=False, index=True),
    sa.Column("kind", sa.String(64), nullable=False),
    sa.Column("content", JSONB, nullable=False),
    sa.Column("sha256", sa.CHAR(64), nullable=False),
    _ts("created_at"),
)

ledger_entry = sa.Table(
    "ledger_entry",
    metadata,
    sa.Column("investigation_id", sa.ForeignKey("investigation.id"), primary_key=True),
    sa.Column("seq", sa.Integer, primary_key=True),
    sa.Column("entry_type", sa.String(64), nullable=False),
    sa.Column("content", JSONB, nullable=False),
    sa.Column("content_hash", sa.CHAR(64), nullable=False),
    sa.Column("prev_hash", sa.CHAR(64)),
    sa.Column("entry_hash", sa.CHAR(64), nullable=False, unique=True),
    _ts("created_at"),
    sa.CheckConstraint("seq >= 1", name="seq_positive"),
    sa.CheckConstraint("(seq = 1) = (prev_hash IS NULL)", name="prev_hash_only_first"),
)

human_action = sa.Table(
    "human_action",
    metadata,
    sa.Column("id", sa.String(64), primary_key=True),
    _case_fk(),
    sa.Column("user", sa.String(128), nullable=False),
    sa.Column("action", sa.String(64), nullable=False),
    sa.Column("reason", sa.Text),
    _ts("created_at"),
)

# Eventos normalizados (H2-01). Inmutables: soc_app solo tiene SELECT e INSERT.
event = sa.Table(
    "event",
    metadata,
    sa.Column("id", sa.BigInteger, sa.Identity(), primary_key=True),
    sa.Column("investigation_id", sa.ForeignKey("investigation.id"), nullable=False),
    sa.Column("artifact_id", sa.ForeignKey("artifact.id"), nullable=False),
    sa.Column("source_ref", sa.String(128), nullable=False),
    _ts("time_utc"),
    sa.Column("time_original", sa.Text, nullable=False),
    sa.Column("tz_source", _enum(TzSource, "tz_source"), nullable=False),
    sa.Column("class_uid", sa.Integer, nullable=False),
    sa.Column("activity_id", sa.Integer),
    sa.Column("status_id", sa.Integer),
    sa.Column("host", sa.Text),
    sa.Column("user", sa.Text),
    sa.Column("src_ip", INET),
    sa.Column("dst_ip", INET),
    sa.Column("process", sa.Text),
    sa.Column("attributes", JSONB, nullable=False),
    sa.Column("parser", sa.String(64), nullable=False),
    sa.Column("raw", sa.Text, nullable=False),
    # Un mismo registro no se ingiere dos veces con el mismo parser.
    sa.UniqueConstraint("artifact_id", "source_ref", "parser", name="uq_event_origin"),
    # Los filtros de logs.query (H2-04) y el orden de la línea de tiempo (H2-10).
    sa.Index("ix_event_case_time", "investigation_id", "time_utc"),
    sa.Index("ix_event_case_user", "investigation_id", "user"),
    sa.Index("ix_event_case_src_ip", "investigation_id", "src_ip"),
)

# Consultas a proveedores de inteligencia (H3-02): una fila por petición enviada, también
# las fallidas. Sirve de caché (la última respuesta válida) y de cuenta de la cuota.
# Global, no por caso: el veredicto sobre un IOC público no depende del caso.
intel_result = sa.Table(
    "intel_result",
    metadata,
    sa.Column("id", sa.BigInteger, sa.Identity(), primary_key=True),
    sa.Column("provider", sa.String(64), nullable=False),
    sa.Column("ioc_kind", sa.String(16), nullable=False),
    sa.Column("ioc_value", sa.Text, nullable=False),
    sa.Column("verdict", _enum(IntelVerdict, "intel_verdict"), nullable=False),
    sa.Column("detections", sa.Integer),
    sa.Column("total", sa.Integer),
    sa.Column("reference", sa.Text),
    sa.Column("error", sa.Text),
    sa.Column("raw", JSONB, nullable=False),
    _ts("requested_at"),
    sa.Index("ix_intel_result_lookup", "provider", "ioc_kind", "ioc_value", "requested_at"),
    sa.Index("ix_intel_result_quota", "provider", "requested_at"),
)
