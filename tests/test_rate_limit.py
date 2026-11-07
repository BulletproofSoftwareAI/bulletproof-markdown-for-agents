"""The per-client rate-limit table stays bounded.

Every distinct client IP used to leave a key in ``_rate_limit`` for the life of
the process, so a service reached directly by many clients grew without bound.
Idle clients (no request inside the window) are now swept once per window.

The clock is a fake (``main.time.time`` is patched), so nothing here depends on
wall-clock timing.
"""

import asyncio
import importlib
import types

import pytest
from fastapi.responses import PlainTextResponse


@pytest.fixture
def main(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("RATE_LIMIT_WINDOW", "60")
    import app.main as m
    m = importlib.reload(m)
    clock = types.SimpleNamespace(now=1_000_000.0)
    monkeypatch.setattr(m.time, "time", lambda: clock.now)
    m._clock = clock
    yield m
    monkeypatch.delenv("RATE_LIMIT_REQUESTS")
    monkeypatch.delenv("RATE_LIMIT_WINDOW")
    importlib.reload(m)


def _hit(m, ip: str) -> int:
    async def call_next(_request):
        return PlainTextResponse("ok")

    request = types.SimpleNamespace(client=types.SimpleNamespace(host=ip))
    return asyncio.run(m.rate_limit_middleware(request, call_next)).status_code


def test_idle_clients_leave_no_key(main):
    for i in range(50):
        assert _hit(main, f"198.51.100.{i}") == 200
    assert len(main._rate_limit) == 50

    main._clock.now += main.RATE_LIMIT_WINDOW + 1
    assert _hit(main, "203.0.113.9") == 200
    # Only the client seen inside the current window is left.
    assert set(main._rate_limit) == {"203.0.113.9"}


def test_sweep_keeps_active_clients_limited(main):
    for _ in range(main.RATE_LIMIT_REQUESTS):
        assert _hit(main, "192.0.2.1") == 200
    assert _hit(main, "192.0.2.1") == 429

    # A sweep runs (a full window after the first request) while 192.0.2.1's
    # newest request is still inside the window: its history survives.
    main._clock.now += main.RATE_LIMIT_WINDOW - 1
    main._rate_limit_next_sweep = main._clock.now  # force the sweep on this request
    assert _hit(main, "203.0.113.5") == 200
    assert "192.0.2.1" in main._rate_limit


def test_a_client_is_admitted_again_after_the_window(main):
    for _ in range(main.RATE_LIMIT_REQUESTS):
        assert _hit(main, "192.0.2.2") == 200
    assert _hit(main, "192.0.2.2") == 429
    main._clock.now += main.RATE_LIMIT_WINDOW + 1
    assert _hit(main, "192.0.2.2") == 200
