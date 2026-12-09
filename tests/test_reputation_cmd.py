"""`vigil reputation <ioc>` (H3-07), con proveedores falsos y sin red."""

import json
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from typer.testing import CliRunner

from vigil_investigate.app import intel as intel_app
from vigil_investigate.app import workspace
from vigil_investigate.cli import main as cli_main
from vigil_investigate.cli.main import app
from vigil_investigate.domain.intel import IntelStatus, ProviderVerdict, aggregate
from vigil_investigate.storage.tables import intel_result

runner = CliRunner()
IP = "9.9.9.9"  # global; los proveedores son falsos y no se consulta de verdad


def _v(provider, verdict, value=IP, kind="ip", **kw):
    return ProviderVerdict(provider=provider, ioc_kind=kind, ioc_value=value, verdict=verdict,
                           requested_at=datetime.now(UTC), **kw)  # fmt: skip


class _Provider:
    kinds = frozenset({"ip", "domain", "url", "hash", "email"})
    per_minute = per_day = None
    ttl_s = 3600

    def __init__(self, name, verdict):
        self.name, self.verdict, self.queried = name, verdict, []

    def lookup(self, ioc):
        self.queried.append(ioc.value)
        return _v(self.name, self.verdict, ioc.value, ioc.kind)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("sin indicadores", "No se reconoce un IOC"),
        ("10.0.0[.]5", "nunca se consulta fuera"),
        ("hxxp://dc01.corp/x", "dominio interno"),
        ("hxxp://bad[.]example/a?token=abc", "--permitir-parametros"),
    ],
)
def test_refuses_before_any_query(text, message):
    provider = _Provider("a", "malicious")
    with pytest.raises(ValueError, match=message):
        intel_app.check_reputation(None, text, providers=[provider])
    assert provider.queried == []


def test_needs_providers(monkeypatch):
    monkeypatch.delenv("VIGIL_INTEL_PROVIDERS", raising=False)
    with pytest.raises(ValueError, match="VIGIL_INTEL_PROVIDERS"):
        intel_app.check_reputation(None, IP)


def _cli(monkeypatch, result):
    calls = []

    class _Ws:
        @contextmanager
        def transaction(self):
            yield None

        def close(self):
            pass

    def fake(conn, text, allow_params=False):
        calls.append((text, allow_params))
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(workspace.Workspace, "from_env", classmethod(lambda cls: _Ws()))
    monkeypatch.setattr(intel_app, "check_reputation", fake)
    monkeypatch.setattr(cli_main.console, "width", 200)
    return calls


def test_cli_shows_each_provider_and_the_aggregate(monkeypatch):
    result = aggregate(
        [
            _v("otx", "suspicious", detections=12, reference="https://otx.example/ip/9.9.9.9"),
            _v("virustotal", "clean", detections=0, total=70, cached=True),
        ]
    )
    calls = _cli(monkeypatch, result)
    res = runner.invoke(app, ["reputation", IP])
    assert res.exit_code == 0, res.output
    assert "otx" in res.output and "12" in res.output and "virustotal (caché)" in res.output
    assert "0/70" in res.output and "sospechoso (una sola fuente)" in res.output
    assert "Los proveedores no coinciden" in res.output
    assert calls == [(IP, False)]

    res = runner.invoke(
        app, ["reputation", "http://bad.example/?q=1", "--permitir-parametros", "--json"]
    )
    assert json.loads(res.output)["status"] == "suspicious"
    assert calls[-1] == ("http://bad.example/?q=1", True)


def test_cli_reports_refusals(monkeypatch):
    _cli(monkeypatch, ValueError("10.0.0.5 nunca se consulta fuera: no es una IP pública"))
    res = runner.invoke(app, ["reputation", "10.0.0.5"])
    assert res.exit_code == 2 and "nunca se consulta fuera" in res.output


# --- Con PostgreSQL ---


def test_check_reputation_queries_every_provider(conn):
    conn.execute(sa.delete(intel_result))
    a, b = _Provider("a", "malicious"), _Provider("b", "clean")
    out = intel_app.check_reputation(conn, "hxxp://bad[.]example/a?x=1", True, [a, b])
    assert a.queried == b.queried == ["http://bad.example/a?x=1"]
    assert out.ioc_kind == "url" and out.status is IntelStatus.SUSPICIOUS
    assert conn.execute(sa.select(sa.func.count()).select_from(intel_result)).scalar_one() == 2
