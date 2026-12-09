"""Agregación de veredictos entre proveedores (diseño técnico §5.4)."""

from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa

from vigil_investigate.core.intel import reputation
from vigil_investigate.domain.intel import IntelStatus, IntelVerdict, ProviderVerdict, aggregate
from vigil_investigate.storage.tables import intel_result
from vigil_investigate.tools.ioc import Ioc, ioc_id

T0 = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
IP = "198.51.100.7"


def _v(provider, verdict, detections=None, total=None, at=T0, error=None, value=IP):
    return ProviderVerdict(
        provider=provider,
        ioc_kind="ip",
        ioc_value=value,
        verdict=verdict,
        detections=detections,
        total=total,
        error=error,
        requested_at=at,
    )


@pytest.mark.parametrize(
    ("verdicts", "local", "status"),
    [
        (["malicious", "suspicious"], False, IntelStatus.CORROBORATED),
        (["suspicious"], True, IntelStatus.CORROBORATED),  # una fuente + evidencia local
        (["malicious"], False, IntelStatus.SUSPICIOUS),  # fuente aislada: nunca maliciosa
        (["malicious", "clean"], False, IntelStatus.SUSPICIOUS),
        (["clean", "unknown"], False, IntelStatus.NO_DETECTIONS),
        (["unknown", "unknown"], False, IntelStatus.UNKNOWN),
        (["unknown", "unverified"], False, IntelStatus.UNKNOWN),
        (["unverified", "unverified"], True, IntelStatus.UNVERIFIED),
    ],
)
def test_status_rules(verdicts, local, status):
    out = aggregate([_v(f"p{i}", v) for i, v in enumerate(verdicts)], local_evidence=local)
    assert out.status is status and out.local_evidence is local
    assert out.ioc_kind == "ip" and out.ioc_value == IP


def test_discrepancies_and_limitations_per_provider():
    out = aggregate(
        [
            _v("virustotal", "clean", 0, 70),
            _v("otx", "suspicious", 12),
            _v("abuse", "unverified", error="cuota diaria de abuse agotada"),
        ]
    )
    assert out.status is IntelStatus.SUSPICIOUS and out.positives == ("otx",)
    assert [p.provider for p in out.providers] == ["abuse", "otx", "virustotal"]
    assert out.discrepancies == (
        "Los proveedores no coinciden: abuse: unverified; otx: suspicious (12); "
        + "virustotal: clean (0/70)",
    )
    assert out.limitations == (f"abuse no pudo verificar {IP}: cuota diaria de abuse agotada",)


def test_agreement_has_no_discrepancy():
    assert aggregate([_v("a", "malicious"), _v("b", "suspicious")]).discrepancies == ()
    assert aggregate([_v("a", "clean"), _v("b", "unknown")]).discrepancies == ()


def test_a_provider_counts_once_with_its_latest_verdict():
    old, new = _v("otx", "suspicious"), _v("otx", "clean", at=T0 + timedelta(hours=1))
    out = aggregate([new, old, _v("otx", "malicious", at=T0 - timedelta(days=1))])
    assert out.status is IntelStatus.NO_DETECTIONS and out.providers == (new,)
    # El mismo proveedor dos veces no son dos fuentes independientes.
    assert aggregate([_v("otx", "malicious"), _v("otx", "suspicious")]).status == "suspicious"


def test_rejects_empty_or_mixed_iocs():
    with pytest.raises(ValueError, match="no hay veredictos"):
        aggregate([])
    with pytest.raises(ValueError, match="mismo IOC"):
        aggregate([_v("a", "clean"), _v("b", "clean", value="198.51.100.8")])


class _Provider:
    kinds = frozenset({"ip"})
    per_minute = per_day = None
    ttl_s = 3600

    def __init__(self, name, verdict):
        self.name, self.verdict = name, verdict

    def lookup(self, ioc):
        return _v(self.name, self.verdict, value=ioc.value)


def test_reputation_needs_providers():
    with pytest.raises(ValueError, match="proveedores"):
        reputation(None, [], Ioc(id=ioc_id("ip", IP), kind="ip", value=IP, count=1, refs=[]))


# --- Con PostgreSQL ---


def test_reputation_queries_every_provider(conn):
    conn.execute(sa.delete(intel_result))
    ioc = Ioc(id=ioc_id("ip", IP), kind="ip", value=IP, count=1, refs=[])
    out = reputation(conn, [_Provider("a", "malicious"), _Provider("b", "suspicious")], ioc)
    assert out.status is IntelStatus.CORROBORATED and out.positives == ("a", "b")
    assert all(
        p.verdict in (IntelVerdict.MALICIOUS, IntelVerdict.SUSPICIOUS) for p in out.providers
    )
    assert conn.execute(sa.select(sa.func.count()).select_from(intel_result)).scalar_one() == 2
