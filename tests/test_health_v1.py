"""health/v1 conformance (bulletproof-marketplace contracts/health-v1.md).

The contract's conformance list: the shape; 503 only when a required check is down; every
optional dependency `off` when unconfigured and `degraded` (never `down`) when it fails; no
URL or secret in any `detail`; public, uncached, no side effects. The deployment fields the
older answer carried (injection, trusted_hosts, documents, ...) stay.
"""
from __future__ import annotations

import re

import pytest

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
SNAKE = re.compile(r"^[a-z][a-z0-9_]*$")
# A detail carries counts, versions and error class names only.
LEAKS = re.compile(r"://|(?:^|\s)/[A-Za-z]|\\|@|token|secret|password|EXAMPLE-", re.I)


def assert_health_v1(body: dict, code: int, name: str) -> None:
    assert body["contract"] == "health/v1"
    assert body["name"] == name
    assert SEMVER.match(body["version"]), body["version"]
    assert body["status"] in ("ok", "degraded", "down")
    assert isinstance(body["checks"], list) and body["checks"]
    seen = set()
    for c in body["checks"]:
        assert set(c) == {"name", "status", "detail"}, c
        assert SNAKE.match(c["name"]) and c["name"] not in seen, c
        seen.add(c["name"])
        assert c["status"] in ("ok", "degraded", "down", "off"), c
        assert isinstance(c["detail"], str) and c["detail"] and not LEAKS.search(c["detail"]), c
    ranks = {"ok": 0, "degraded": 1, "down": 2}
    worst = max((ranks[c["status"]] for c in body["checks"] if c["status"] != "off"), default=0)
    assert ranks[body["status"]] == worst
    assert code == (503 if body["status"] == "down" else 200)



def by_name(body):
    return {c["name"]: c for c in body["checks"]}


def test_installed_alone_is_ok_with_optional_checks_off(app_factory):
    main, client = app_factory()
    r = client.get("/health")
    body = r.json()
    assert_health_v1(body, r.status_code, "markdown-for-agents")
    assert body["status"] == "ok" and body["version"] == main.__version__
    checks = by_name(body)
    assert checks["http_client"]["status"] == "ok"
    assert checks["browser"]["status"] == "off" and body["playwright"] == "disabled"
    assert checks["classifier"]["status"] == "off" and body["classifier"] == "off"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-type"].startswith("application/json")


def test_head_still_answers(app_factory):
    _, client = app_factory()
    assert client.head("/health").status_code == 200


def test_browser_down_is_degraded_and_health_does_not_restart_it(app_factory, monkeypatch):
    main, client = app_factory()
    monkeypatch.setattr(main, "PLAYWRIGHT_ENABLED", True)
    monkeypatch.setattr(main, "_browser", None)
    started = []

    async def no_start():
        started.append(1)

    monkeypatch.setattr(main, "_start_browser", no_start)
    r = client.get("/health")
    body = r.json()
    assert_health_v1(body, r.status_code, "markdown-for-agents")
    assert r.status_code == 200 and body["status"] == "degraded"
    assert by_name(body)["browser"]["status"] == "degraded" and body["playwright"] == "failed"
    assert started == []  # no side effects


def test_connected_browser_is_ok(app_factory, monkeypatch):
    main, client = app_factory()

    class Browser:
        contexts = []

        def is_connected(self):
            return True

        async def close(self):  # the lifespan closes the browser at shutdown
            pass

    monkeypatch.setattr(main, "PLAYWRIGHT_ENABLED", True)
    monkeypatch.setattr(main, "_browser", Browser())
    body = client.get("/health").json()
    assert by_name(body)["browser"]["status"] == "ok" and body["playwright"] == "active"


class _CrashedBrowser:
    """A browser whose process died: Playwright keeps the object and its contexts list
    (which never raises), and is_connected() turns False."""
    contexts = []

    def __init__(self):
        self.closed = False

    def is_connected(self):
        return False

    async def close(self):
        self.closed = True


def test_crashed_browser_object_is_degraded_without_a_restart(app_factory, monkeypatch):
    main, client = app_factory()
    started = []

    async def no_start():
        started.append(1)

    monkeypatch.setattr(main, "PLAYWRIGHT_ENABLED", True)
    monkeypatch.setattr(main, "_browser", _CrashedBrowser())
    monkeypatch.setattr(main, "_start_browser", no_start)
    r = client.get("/health")
    body = r.json()
    assert_health_v1(body, r.status_code, "markdown-for-agents")
    assert r.status_code == 200 and body["status"] == "degraded"
    assert by_name(body)["browser"]["status"] == "degraded" and body["playwright"] == "failed"
    assert started == []  # health has no side effects


def test_render_path_restarts_a_crashed_browser_object(app_factory, monkeypatch):
    import asyncio

    main, _ = app_factory()
    crashed = _CrashedBrowser()

    class _Fresh:
        async def close(self):
            pass

    fresh = _Fresh()

    async def start():
        main._browser = fresh

    monkeypatch.setattr(main, "PLAYWRIGHT_ENABLED", True)
    monkeypatch.setattr(main, "_browser", crashed)
    monkeypatch.setattr(main, "_start_browser", start)
    assert asyncio.run(main._get_healthy_browser()) is fresh
    assert crashed.closed


@pytest.mark.parametrize("state,status,detail", [
    ("off", "ok", "no classification yet"),
    ("ok", "ok", "last classification ok"),
    ("degraded", "degraded", "last classification unavailable"),
])
def test_classifier_states(app_factory, monkeypatch, state, status, detail):
    main, client = app_factory()
    monkeypatch.setattr(main, "INJECTION_CLASSIFIER", True)
    monkeypatch.setattr(main, "_classifier_state", state)
    r = client.get("/health")
    body = r.json()
    assert_health_v1(body, r.status_code, "markdown-for-agents")
    assert by_name(body)["classifier"] == {"name": "classifier", "status": status, "detail": detail}
    assert r.status_code == 200


def test_http_client_not_started_is_down_and_503(app_factory, monkeypatch):
    main, client = app_factory()
    real = main._http_client
    main._http_client = None
    try:
        r = client.get("/health")
    finally:
        main._http_client = real  # the lifespan closes it at shutdown
    body = r.json()
    assert_health_v1(body, r.status_code, "markdown-for-agents")
    assert r.status_code == 503 and by_name(body)["http_client"]["status"] == "down"


def test_trusted_hosts_stay_out_of_every_detail(app_factory):
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="docs.example.com")
    body = client.get("/health").json()
    assert body["trusted_hosts"] == ["docs.example.com"]  # older deployment field, kept
    assert all("example.com" not in c["detail"] for c in body["checks"])


def test_conformance_helper_rejects_a_leaky_detail():
    body = {"contract": "health/v1", "name": "markdown-for-agents", "version": "1.0.0", "status": "ok",
            "checks": [{"name": "browser", "status": "ok", "detail": "ws://127.0.0.1:9222"}]}
    with pytest.raises(AssertionError):
        assert_health_v1(body, 200, "markdown-for-agents")
