"""Salvaguardas de salida e intel.lookup (H3-06), con proveedores falsos y sin red."""

from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from pydantic import ValidationError

from vigil_investigate.app.cases import add_artifact, approve_intel_lookup, run_tool
from vigil_investigate.core.tools import ToolRunner, default_registry
from vigil_investigate.domain.intel import IntelStatus, ProviderVerdict
from vigil_investigate.evidence import ledger
from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.storage.tables import human_action, intel_result
from vigil_investigate.tools.intel.guards import (
    INTERNAL_SUFFIXES,
    blocked,
    internal_suffixes,
    needs_approval,
)
from vigil_investigate.tools.intel.lookup import LookupIn, lookup, providers_from_env
from vigil_investigate.tools.ioc import Ioc, ioc_id

CASE_ID = "INC-TEST-1"  # el caso que crea el fixture conn (conftest.py)
# Las IP de documentación (203.0.113.0/24…) no son públicas y nunca saldrían: para probar una
# que sí sale hace falta una global. Los proveedores son falsos: no se consulta de verdad.
PUBLIC_IP = "9.9.9.9"


def _ioc(value, kind):
    return Ioc(id=ioc_id(kind, value), kind=kind, value=value, count=1, refs=[])


@pytest.mark.parametrize(
    ("value", "kind", "reason"),
    [
        ("10.0.0.5", "ip", "no es una IP pública"),
        ("203.0.113.7", "ip", "no es una IP pública"),  # documentación
        ("::1", "ip", "no es una IP pública"),
        ("dc01.corp", "domain", "dominio interno (corp)"),
        ("printer.home.arpa", "domain", "dominio interno"),
        ("files.acme.example", "domain", "dominio interno (acme.example)"),  # configurado
        ("ana@intranet", "email", "nombre de red local"),
        ("http://10.0.0.5/admin", "url", "no es una IP pública"),
        ("https://wiki.acme.example/x", "url", "dominio interno"),
    ],
)
def test_blocked(value, kind, reason, monkeypatch):
    monkeypatch.setenv("VIGIL_INTERNAL_DOMAINS", " acme.example ,")
    assert reason in blocked(_ioc(value, kind), internal_suffixes())


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (PUBLIC_IP, "ip"),
        ("bad.example", "domain"),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hash"),
        ("http://bad.example/x.sh", "url"),
    ],
)
def test_allowed(value, kind):
    assert blocked(_ioc(value, kind), INTERNAL_SUFFIXES) is None
    assert needs_approval(_ioc(value, kind)) is None


def test_urls_with_parameters_need_approval():
    assert needs_approval(_ioc("http://bad.example/a?token=abc", "url"))
    assert needs_approval(_ioc("http://bad.example/a#frag", "url"))
    assert needs_approval(_ioc("http://bad.example/a", "url")) is None


def test_providers_from_env(monkeypatch):
    monkeypatch.delenv("VIGIL_INTEL_PROVIDERS", raising=False)
    assert providers_from_env() == []  # nada sale por defecto
    monkeypatch.setenv("VIGIL_INTEL_PROVIDERS", "OTX, otx")
    assert [p.name for p in providers_from_env()] == ["otx"]
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setenv("VIGIL_INTEL_PROVIDERS", "otx,virustotal")
    with pytest.raises(ValueError, match="VIRUSTOTAL_API_KEY"):
        providers_from_env()
    monkeypatch.setenv("VIGIL_INTEL_PROVIDERS", "shodan")
    with pytest.raises(ValueError, match="desconocido"):
        providers_from_env()


def test_input_takes_only_ioc_ids():
    with pytest.raises(ValidationError):
        LookupIn(ioc_ids=["203.0.113.7"])  # texto libre, no un ID
    with pytest.raises(ValidationError):
        LookupIn(ioc_ids=[ioc_id("ip", PUBLIC_IP)] * 2)
    with pytest.raises(ValidationError):
        LookupIn(ioc_ids=[ioc_id("ip", f"198.51.100.{i}") for i in range(6)])


class _Ctx:
    case_id = CASE_ID

    def __init__(self, iocs, approved=(), providers=True):
        self.iocs = {i.id: i for i in iocs}
        self.approved, self.providers, self.queried = set(approved), providers, []

    def find_ioc(self, ioc_id):
        return self.iocs.get(ioc_id)

    def lookup_approved(self, ioc_id):
        return ioc_id in self.approved

    def intel_available(self):
        if self.providers is None:
            raise ValueError("Proveedor de inteligencia desconocido: x")
        return self.providers

    def reputation(self, ioc):
        from vigil_investigate.domain.intel import aggregate

        self.queried.append(ioc.value)
        return aggregate([_verdict("fake", "suspicious", ioc)])


def _verdict(provider, verdict, ioc):
    return ProviderVerdict(provider=provider, ioc_kind=ioc.kind, ioc_value=ioc.value,
                           verdict=verdict, requested_at=datetime.now(UTC))  # fmt: skip


def test_tool_applies_guards_before_any_query():
    public, private = _ioc(PUBLIC_IP, "ip"), _ioc("10.0.0.5", "ip")
    url = _ioc("http://bad.example/a?token=abc", "url")
    ctx = _Ctx([public, private, url])
    out = lookup(LookupIn(ioc_ids=[public.id, private.id, url.id, ioc_id("ip", "1.1.1.1")]), ctx)
    assert ctx.queried == [PUBLIC_IP]  # lo demás nunca llega al proveedor
    assert out.status == "partial"
    reasons = {s.ioc_id: s.reason for s in out.data.skipped}
    assert "no es una IP pública" in reasons[private.id]
    assert f"/aprobar {url.id}" in reasons[url.id]
    assert "no es un IOC extraído" in reasons[ioc_id("ip", "1.1.1.1")]
    assert out.summary["results"][0]["status"] == "suspicious"

    approved = lookup(LookupIn(ioc_ids=[url.id]), _Ctx([url], approved=[url.id]))
    assert approved.status == "ok" and approved.data.results[0].ioc_value == url.value


def test_tool_without_providers_sends_nothing():
    ioc = _ioc(PUBLIC_IP, "ip")
    out = lookup(LookupIn(ioc_ids=[ioc.id]), _Ctx([ioc], providers=False))
    assert out.status == "unavailable" and "VIGIL_INTEL_PROVIDERS" in out.limitations[0]
    out = lookup(LookupIn(ioc_ids=[ioc.id]), _Ctx([ioc], providers=None))
    assert out.status == "unavailable" and "desconocido" in out.limitations[0]


# --- Con PostgreSQL ---


class _Provider:
    name = "fake"
    kinds = frozenset({"ip", "domain", "url", "hash"})
    per_minute = per_day = None
    ttl_s = 3600

    def __init__(self):
        self.queried = []

    def lookup(self, ioc):
        self.queried.append(ioc.value)
        return _verdict(self.name, "malicious", ioc)


def test_intel_lookup_end_to_end(conn, tmp_path):
    conn.execute(sa.delete(intel_result))
    store = ArtifactStore(tmp_path / "store")
    src = tmp_path / "proxy.log"
    src.write_text(
        f"GET http://bad.example/a?token=abc from {PUBLIC_IP}\nGET http://10.0.0.5/admin\n",
        "utf-8",
    )
    art = add_artifact(conn, store, CASE_ID, src)
    assert run_tool(conn, store, CASE_ID, "ioc.extract", {"artifact_id": art.id}).status == "ok"

    provider = _Provider()
    runner = ToolRunner(default_registry(), store, intel_providers=[provider])
    url_id = ioc_id("url", "http://bad.example/a?token=abc")
    ids = [ioc_id("ip", PUBLIC_IP), url_id, ioc_id("ip", "10.0.0.5")]
    first = runner.run(conn, CASE_ID, "intel.lookup", {"ioc_ids": ids})
    assert first.status == "partial" and provider.queried == [PUBLIC_IP]
    assert first.summary["results"][0]["status"] == IntelStatus.SUSPICIOUS  # una sola fuente

    with pytest.raises(ValueError, match="nunca se consulta fuera"):
        approve_intel_lookup(conn, CASE_ID, ioc_id("ip", "10.0.0.5"), "ana")
    with pytest.raises(LookupError):
        approve_intel_lookup(conn, CASE_ID, ioc_id("ip", "198.51.100.99"), "ana")
    assert approve_intel_lookup(conn, CASE_ID, url_id, "ana") == "http://bad.example/a?token=abc"
    approve_intel_lookup(conn, CASE_ID, url_id, "ana")  # aprobar dos veces no duplica
    actions = conn.execute(sa.select(human_action.c.action, human_action.c.user)).all()
    assert actions == [(f"intel_lookup_approved:{url_id}", "ana")]

    second = runner.run(conn, CASE_ID, "intel.lookup", {"ioc_ids": [url_id]})
    assert second.status == "ok" and provider.queried[-1] == "http://bad.example/a?token=abc"
    chain = ledger.entries(conn, CASE_ID)
    assert [e.entry_type for e in chain].count("intel_lookup_approved") == 1
    assert ledger.verify_chain(chain) == []
