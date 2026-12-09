"""lookup con caché, cuota y reintentos, sobre un proveedor falso (sin red)."""

from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa
from pydantic import ValidationError

from vigil_investigate.core import intel
from vigil_investigate.core.intel import lookup
from vigil_investigate.domain.intel import IntelVerdict, ProviderVerdict
from vigil_investigate.storage.tables import intel_result
from vigil_investigate.tools.intel import ProviderError
from vigil_investigate.tools.ioc import Ioc, ioc_id

T0 = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


def _ioc(value="198.51.100.20", kind="ip"):
    return Ioc(id=ioc_id(kind, value), kind=kind, value=value, count=1, refs=[])


class Clock:
    """Reloj falso: sleep avanza el tiempo en lugar de esperar."""

    def __init__(self):
        self.t, self.sleeps = T0, []

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.t += timedelta(seconds=seconds)


class FakeProvider:
    name = "fake"
    kinds = frozenset({"ip", "domain"})
    per_minute = None
    per_day = None
    ttl_s = 3600

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), 0

    def lookup(self, ioc):
        self.calls += 1
        answer = self.answers.pop(0) if self.answers else "malicious"
        if isinstance(answer, Exception):
            raise answer
        return ProviderVerdict(
            provider=self.name,
            ioc_kind=ioc.kind,
            ioc_value=answer if answer.startswith("otro") else ioc.value,
            verdict="malicious" if answer.startswith("otro") else answer,
            detections=3,
            total=70,
            requested_at=T0,
            raw={"answer": answer},
        )


def test_verdict_model_validates():
    with pytest.raises(ValidationError):
        ProviderVerdict(provider="x", ioc_kind="mac", ioc_value="a", verdict="clean",
                        requested_at=T0)  # fmt: skip
    with pytest.raises(ValidationError):
        ProviderVerdict(provider="x", ioc_kind="ip", ioc_value="a", verdict="clean",
                        requested_at=datetime(2026, 12, 9))  # fmt: skip


def test_unsupported_kind_never_calls_the_provider():
    provider = FakeProvider()
    out = lookup(None, provider, _ioc("a" * 64, "hash"))  # sin conexión: no la necesita
    assert out.verdict is IntelVerdict.UNVERIFIED and "hash" in out.error
    assert provider.calls == 0


# --- Con PostgreSQL ---


@pytest.fixture
def clean(conn):
    conn.execute(sa.delete(intel_result))  # la tabla es global; el fixture la deshace
    return conn


def _rows(conn):
    return conn.execute(
        sa.select(intel_result.c.verdict, intel_result.c.error).order_by(intel_result.c.id)
    ).all()


def test_result_is_cached_until_ttl(clean):
    clock, provider = Clock(), FakeProvider("malicious", "clean")
    first = lookup(clean, provider, _ioc(), clock.now, clock.sleep)
    assert first.verdict is IntelVerdict.MALICIOUS and not first.cached
    assert first.requested_at == T0 and first.raw == {"answer": "malicious"}

    clock.t += timedelta(minutes=59)
    again = lookup(clean, provider, _ioc(), clock.now, clock.sleep)
    assert again.cached and again.verdict is IntelVerdict.MALICIOUS and provider.calls == 1
    assert again.detections == 3 and again.total == 70

    clock.t += timedelta(minutes=2)
    fresh = lookup(clean, provider, _ioc(), clock.now, clock.sleep)
    assert fresh.verdict is IntelVerdict.CLEAN and provider.calls == 2


def test_retries_with_growing_wait_then_succeeds(clean):
    clock = Clock()
    provider = FakeProvider(ProviderError("503", retryable=True), OSError("reset"), "suspicious")
    out = lookup(clean, provider, _ioc(), clock.now, clock.sleep)
    assert out.verdict is IntelVerdict.SUSPICIOUS and provider.calls == 3
    assert clock.sleeps == [1.0, 2.0]
    assert [r.verdict for r in _rows(clean)] == ["unverified", "unverified", "suspicious"]


def test_errors_are_unverified_and_not_cached(clean):
    clock = Clock()
    provider = FakeProvider(*[ProviderError("timeout", retryable=True)] * 3)
    out = lookup(clean, provider, _ioc(), clock.now, clock.sleep)
    assert out.verdict is IntelVerdict.UNVERIFIED and out.error == "timeout"
    assert provider.calls == intel.MAX_ATTEMPTS and len(_rows(clean)) == 3

    # Un error no queda en caché: la siguiente consulta vuelve a preguntar.
    assert lookup(clean, provider, _ioc(), clock.now, clock.sleep).verdict == "malicious"


def test_non_retryable_and_long_retry_after_stop_at_once(clean):
    clock = Clock()
    provider = FakeProvider(ProviderError("clave no válida"))
    out = lookup(clean, provider, _ioc(), clock.now, clock.sleep)
    assert out.error == "clave no válida" and provider.calls == 1 and clock.sleeps == []

    provider = FakeProvider(ProviderError("429", retryable=True, retry_after=3600))
    out = lookup(clean, provider, _ioc("bad.example", "domain"), clock.now, clock.sleep)
    assert out.error == "429" and provider.calls == 1 and clock.sleeps == []


def test_answer_about_another_ioc_is_rejected(clean):
    clock = Clock()
    out = lookup(clean, FakeProvider("otro.example"), _ioc(), clock.now, clock.sleep)
    assert out.verdict is IntelVerdict.UNVERIFIED and "no corresponde" in out.error


def test_quota_per_minute_waits_and_per_day_stops(clean):
    clock, provider = Clock(), FakeProvider()
    provider.per_minute, provider.per_day = 2, 3
    for value in ("198.51.100.1", "198.51.100.2"):
        lookup(clean, provider, _ioc(value), clock.now, clock.sleep)
        clock.t += timedelta(seconds=10)
    # Dos peticiones en el último minuto: espera a que salga la primera (T0 + 60 s).
    lookup(clean, provider, _ioc("198.51.100.3"), clock.now, clock.sleep)
    assert clock.sleeps == [40.0] and provider.calls == 3

    clock.t += timedelta(hours=1)
    out = lookup(clean, provider, _ioc("198.51.100.4"), clock.now, clock.sleep)
    assert out.verdict is IntelVerdict.UNVERIFIED and "cuota diaria" in out.error
    assert provider.calls == 3
    # La caché sigue sirviendo aunque no quede cuota.
    assert lookup(clean, provider, _ioc("198.51.100.3"), clock.now, clock.sleep).cached

    clock.t += timedelta(days=1)
    assert lookup(clean, provider, _ioc("198.51.100.4"), clock.now, clock.sleep).verdict == (
        "malicious"
    )


def test_quota_wait_longer_than_a_minute_gives_up(clean, monkeypatch):
    monkeypatch.setattr(intel, "MAX_QUOTA_WAIT_S", 5.0)
    clock, provider = Clock(), FakeProvider()
    provider.per_minute = 1
    lookup(clean, provider, _ioc("198.51.100.1"), clock.now, clock.sleep)
    out = lookup(clean, provider, _ioc("198.51.100.2"), clock.now, clock.sleep)
    assert "cuota por minuto" in out.error and provider.calls == 1
