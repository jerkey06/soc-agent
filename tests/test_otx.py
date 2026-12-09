"""Conector OTX con respuestas sintéticas (sin red). La forma de las respuestas sigue la
sección "general" real de la API v1."""

import json
from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa

from vigil_investigate.core.intel import lookup
from vigil_investigate.domain.intel import IntelVerdict
from vigil_investigate.storage.tables import intel_result
from vigil_investigate.tools.intel import ProviderError
from vigil_investigate.tools.intel.otx import OtxProvider
from vigil_investigate.tools.ioc import Ioc, ioc_id

FAKE = "valor-ficticio-otx"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _ioc(value, kind):
    return Ioc(id=ioc_id(kind, value), kind=kind, value=value, count=1, refs=[])


def _general(count=0, validation=(), false_positive=(), pulses=None):
    pulses = pulses if pulses is not None else [
        {"id": f"p{i}", "name": f"Pulse {i}", "created": "2026-11-01T00:00:00", "tags": ["ssh"],
         "indicators": ["muchos datos que no se guardan"]}
        for i in range(min(count, 12))
    ]  # fmt: skip
    return {
        "indicator": "x",
        "type": "IPv4",
        "reputation": 0,
        "pulse_info": {"count": count, "pulses": pulses, "references": [], "related": {}},
        "validation": list(validation),
        "false_positive": list(false_positive),
    }


class FakeGet:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, headers))
        status, body, *retry = self.responses.pop(0)
        if isinstance(status, Exception):
            raise status
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        return status, (retry[0] if retry else None), payload


WHITELIST = {"source": "whitelist", "message": "Whitelisted domain", "name": "Whitelisted domain"}


@pytest.mark.parametrize(
    ("body", "verdict", "detections"),
    [
        (_general(count=12), IntelVerdict.SUSPICIOUS, 12),
        (_general(count=0), IntelVerdict.UNKNOWN, 0),
        (_general(count=50, validation=[WHITELIST]), IntelVerdict.CLEAN, 50),  # como example.com
        (_general(count=3, false_positive=[{"assessment": "accepted"}]), IntelVerdict.CLEAN, 3),
    ],
)
def test_verdict_mapping(body, verdict, detections):
    get = FakeGet((200, body))
    out = OtxProvider(get=get).lookup(_ioc("198.51.100.7", "ip"))
    assert out.verdict is verdict and out.detections == detections
    assert out.provider == "otx" and out.ioc_value == "198.51.100.7"
    assert out.reference == "https://otx.alienvault.com/indicator/ip/198.51.100.7"
    assert out.raw["pulse_count"] == detections
    assert len(out.raw["pulses"]) <= 10 and "indicators" not in json.dumps(out.raw)


@pytest.mark.parametrize(
    ("value", "kind", "path"),
    [
        ("198.51.100.7", "ip", "IPv4/198.51.100.7"),
        ("2001:db8::5", "ip", "IPv6/2001%3Adb8%3A%3A5"),
        ("bad.example", "domain", "domain/bad.example"),
        ("c2.bad.example", "domain", "hostname/c2.bad.example"),
        ("http://bad.example/a?b=1", "url", "url/http%3A%2F%2Fbad.example%2Fa%3Fb%3D1"),
        (EMPTY_SHA256, "hash", f"file/{EMPTY_SHA256}"),
    ],
)
def test_request_paths_and_key_header(value, kind, path):
    get = FakeGet((200, _general()))
    OtxProvider(api_key=FAKE, get=get).lookup(_ioc(value, kind))
    url, headers = get.calls[0]
    assert url == f"https://otx.alienvault.com/api/v1/indicators/{path}/general"
    assert headers["User-Agent"] == "VIGIL"
    assert headers["X-OTX-API-KEY"] == FAKE


def test_no_key_sends_no_header_and_repr_hides_key():
    get = FakeGet((200, _general()))
    OtxProvider(get=get).lookup(_ioc("bad.example", "domain"))
    assert "X-OTX-API-KEY" not in get.calls[0][1]
    assert FAKE not in repr(OtxProvider(api_key=FAKE))


def test_from_env(monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", FAKE)
    assert OtxProvider.from_env()._api_key == FAKE
    monkeypatch.setenv("OTX_API_KEY", "")
    assert OtxProvider.from_env()._api_key is None


@pytest.mark.parametrize(
    ("response", "retryable", "message"),
    [
        ((429, b"", "7"), True, "429"),
        ((503, b"error"), True, "503"),
        ((403, b"{}"), False, "OTX_API_KEY"),
        ((400, {"detail": "Invalid IPv4"}), False, "400"),
        ((200, b"<html>"), False, "JSON"),
        ((200, b"[1, 2]"), False, "JSON"),
    ],
)
def test_errors(response, retryable, message):
    with pytest.raises(ProviderError, match=message) as err:
        OtxProvider(get=FakeGet(response)).lookup(_ioc("198.51.100.7", "ip"))
    assert err.value.retryable is retryable
    if response[0] == 429:
        assert err.value.retry_after == 7.0


def test_not_found_is_unknown_and_email_is_not_supported():
    out = OtxProvider(get=FakeGet((404, b""))).lookup(_ioc(EMPTY_SHA256, "hash"))
    assert out.verdict is IntelVerdict.UNKNOWN
    assert "email" not in OtxProvider.kinds


# --- Con PostgreSQL ---


def test_otx_through_lookup_retries_429_then_caches(conn):
    conn.execute(sa.delete(intel_result))
    t = [datetime(2026, 12, 9, 12, 0, tzinfo=UTC)]
    sleeps = []

    def sleep(s):
        sleeps.append(s)
        t[0] += timedelta(seconds=s)

    get = FakeGet((429, b"", "2"), (200, _general(count=4)))
    provider = OtxProvider(get=get)
    ioc = _ioc("203.0.113.9", "ip")
    out = lookup(conn, provider, ioc, lambda: t[0], sleep)
    assert out.verdict is IntelVerdict.SUSPICIOUS and sleeps == [2.0]
    again = lookup(conn, provider, ioc, lambda: t[0], sleep)
    assert again.cached and again.raw["pulse_count"] == 4 and len(get.calls) == 2
