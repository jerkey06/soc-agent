"""Conector de VirusTotal con respuestas sintéticas (sin red ni clave real)."""

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa

from vigil_investigate.core.intel import lookup
from vigil_investigate.domain.intel import IntelVerdict
from vigil_investigate.storage.tables import intel_result
from vigil_investigate.tools.intel import ProviderError, retry_after
from vigil_investigate.tools.intel.virustotal import VirusTotalProvider
from vigil_investigate.tools.ioc import Ioc, ioc_id

FAKE = "valor-ficticio-vt"  # las claves reales son 64 hex: nunca una con esa forma aquí
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _ioc(value, kind):
    return Ioc(id=ioc_id(kind, value), kind=kind, value=value, count=1, refs=[])


def _object(malicious=0, suspicious=0, harmless=0, undetected=0):
    stats = {"malicious": malicious, "suspicious": suspicious, "harmless": harmless,
             "undetected": undetected, "timeout": 0}  # fmt: skip
    return {"data": {"id": "x", "type": "ip_address", "attributes": {
        "last_analysis_stats": stats, "last_analysis_date": 1796731200, "reputation": -5,
        "tags": ["scanner"], "last_analysis_results": {"motor": {"category": "malicious"}},
    }}}  # fmt: skip


class FakeGet:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, headers))
        status, body, *wait = self.responses.pop(0)
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        return status, (wait[0] if wait else None), payload


def _vt(*responses):
    return VirusTotalProvider(FAKE, get=FakeGet(*responses))


@pytest.mark.parametrize(
    ("body", "verdict", "detections", "total"),
    [
        (_object(malicious=5, harmless=60), IntelVerdict.MALICIOUS, 5, 65),
        (_object(malicious=1, harmless=60), IntelVerdict.SUSPICIOUS, 1, 61),
        (_object(suspicious=2, undetected=30), IntelVerdict.SUSPICIOUS, 0, 32),
        (_object(harmless=60, undetected=10), IntelVerdict.CLEAN, 0, 70),
        (_object(), IntelVerdict.UNKNOWN, 0, 0),
    ],
)
def test_verdict_from_analysis_stats(body, verdict, detections, total):
    out = _vt((200, body)).lookup(_ioc("198.51.100.7", "ip"))
    assert out.verdict is verdict and out.detections == detections and out.total == total
    assert out.reference == "https://www.virustotal.com/gui/ip-address/198.51.100.7"
    assert out.raw["reputation"] == -5 and out.raw["tags"] == ["scanner"]
    assert "last_analysis_results" not in out.raw  # el detalle por motor no se guarda


@pytest.mark.parametrize(
    ("value", "kind", "path"),
    [
        ("198.51.100.7", "ip", "ip_addresses/198.51.100.7"),
        ("bad.example", "domain", "domains/bad.example"),
        (EMPTY_SHA256, "hash", f"files/{EMPTY_SHA256}"),
        (
            "http://bad.example/a?b=1",
            "url",
            "urls/" + base64.urlsafe_b64encode(b"http://bad.example/a?b=1").decode().rstrip("="),
        ),
    ],
)
def test_request_paths_and_key_header(value, kind, path):
    get = FakeGet((200, _object()))
    VirusTotalProvider(FAKE, get=get).lookup(_ioc(value, kind))
    url, headers = get.calls[0]
    assert url == f"https://www.virustotal.com/api/v3/{path}"
    assert headers["User-Agent"] == "VIGIL"
    assert headers["x-apikey"] == FAKE and "=" not in url.rsplit("/", 1)[1]


def test_disabled_by_default_and_needs_own_key(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    assert VirusTotalProvider.from_env() is None
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    assert VirusTotalProvider.from_env() is None
    with pytest.raises(ValueError, match="clave propia"):
        VirusTotalProvider("")


def test_from_env_with_public_or_custom_quota(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", FAKE)
    provider = VirusTotalProvider.from_env()
    assert (provider.per_minute, provider.per_day) == (4, 500)
    assert FAKE not in repr(provider)
    monkeypatch.setenv("VIRUSTOTAL_PER_MINUTE", "500")
    monkeypatch.setenv("VIRUSTOTAL_PER_DAY", "30000")
    assert (VirusTotalProvider.from_env().per_minute, VirusTotalProvider.from_env().per_day) == (
        500,
        30000,
    )


@pytest.mark.parametrize(
    ("response", "retryable", "message"),
    [
        ((429, {"error": {"code": "QuotaExceededError"}}, "30"), True, "cuota"),
        ((503, b""), True, "503"),
        ((401, {"error": {"code": "WrongCredentialsError"}}), False, "WrongCredentialsError"),
        ((400, {"error": {"code": "InvalidArgumentError"}}), False, "InvalidArgumentError"),
        ((400, b"<html>"), False, "sin detalle"),
        ((200, {"data": []}), False, "JSON"),
        ((200, b"no json"), False, "JSON"),
    ],
)
def test_errors(response, retryable, message):
    with pytest.raises(ProviderError, match=message) as err:
        _vt(response).lookup(_ioc("198.51.100.7", "ip"))
    assert err.value.retryable is retryable
    if response[0] == 429:
        assert err.value.retry_after == 30.0


def test_not_found_is_unknown_and_email_is_not_supported():
    assert (
        _vt((404, {"error": {"code": "NotFoundError"}})).lookup(_ioc(EMPTY_SHA256, "hash")).verdict
        is IntelVerdict.UNKNOWN
    )
    with pytest.raises(ProviderError, match="email"):
        _vt().lookup(_ioc("ana@corp.example", "email"))


def test_retry_after_parsing():
    assert retry_after("12") == 12.0
    assert retry_after(None) is None
    assert retry_after("Wed, 09 Dec 2026 12:00:00 GMT") is None


# --- Con PostgreSQL ---


def test_public_quota_is_enforced_by_lookup(conn):
    conn.execute(sa.delete(intel_result))
    t = [datetime(2026, 12, 9, 12, 0, tzinfo=UTC)]
    sleeps = []

    def sleep(s):
        sleeps.append(s)
        t[0] += timedelta(seconds=s)

    provider = _vt(*[(200, _object(harmless=1))] * 5)
    for i in range(5):
        lookup(conn, provider, _ioc(f"198.51.100.{i + 1}", "ip"), lambda: t[0], sleep)
        t[0] += timedelta(seconds=1)
    # La quinta petición espera a que la primera salga de la ventana de un minuto.
    assert sleeps == [56.0]
