"""C-2 / C-13 — control characters in target-building headers, and log hygiene.

A CR/LF in X-Original-URL is never legitimate and is refused with 400 before
any fetch. Every log line that prints a client- or page-controlled URL goes
through inj.redact_url or inj.sanitize_log_value, so a decoded newline cannot
forge log records.
"""

import logging

import httpx
import pytest

from tests.conftest import CLEAN_PAGE, html_response


@pytest.mark.parametrize("bad", [
    "https://a.tld/x\r\nX-Injected: 1",
    "https://a.tld/x\ny",
    "https://a.tld/x\x00",
    "https://a.tld/x\x7f",
    "https://a.tld/\tx",
])
def test_control_char_in_x_original_url_is_400_before_fetch(app_factory, mock_origin, bad):
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory()
    resp = client.get("/", headers=[(b"x-original-url", bad.encode("latin-1"))])
    assert resp.status_code == 400
    assert not route.called
    assert len(main._cache) == 0


def test_control_char_in_x_forwarded_host_is_400_before_fetch(app_factory, mock_origin):
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    resp = client.get("/page", headers=[(b"x-forwarded-host", b"a.tld\r\nX-Evil: 1")])
    assert resp.status_code == 400
    assert not route.called


def test_clean_x_original_url_still_fetches(app_factory, mock_origin):
    mock_origin.get("https://a.tld/x").mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    assert client.get("/", headers={"X-Original-URL": "https://a.tld/x"}).status_code == 200


def _mfa_messages(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "mfa"]


def test_logged_url_contains_no_raw_newline(app_factory, mock_origin, caplog):
    """%0a in the ?url= value decodes to a real newline in the URL string."""
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    # W4: validate_url now refuses control characters, so the request is a
    # 4xx before any fetch (it used to reach httpx and 500 on InvalidURL).
    with caplog.at_level(logging.INFO, logger="mfa"):
        resp = client.get("/md?url=https://a.tld/x%0aFAKE%20ERROR%20forged")
    assert resp.status_code == 403
    assert not route.called
    messages = _mfa_messages(caplog)
    assert any("URL validation rejected" in m for m in messages)
    for m in messages:
        assert "\n" not in m and "\r" not in m


@pytest.mark.parametrize("bad", ["%0a", "%0d", "%00", "%7f", "%09", "%1f"])
def test_control_char_in_md_url_param_is_4xx_not_500(app_factory, mock_origin, bad):
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    resp = client.get(f"/md?url=https://a.tld/x{bad}y")
    assert resp.status_code == 403
    assert not route.called


@pytest.mark.parametrize("bad", ["https://a.tld/x\ny", "https://a.tld/\x00", "https://a.tld/\x7f"])
def test_validate_url_rejects_control_characters(app_factory, bad):
    main, _client = app_factory()
    with pytest.raises(ValueError):
        main.validate_url(bad)


def test_httpx_invalid_url_during_fetch_is_400(app_factory, mock_origin):
    """Belt and braces: anything httpx still refuses as InvalidURL is a 400."""
    mock_origin.route().mock(side_effect=httpx.InvalidURL("bad url"))
    main, client = app_factory()
    resp = client.get("/md?url=https://a.tld/x")
    assert resp.status_code == 400
    assert len(main._cache) == 0


def test_origin_error_log_contains_no_raw_newline(app_factory, mock_origin, caplog):
    mock_origin.route().mock(side_effect=httpx.ConnectError("boom\nFAKE forged line"))
    _main, client = app_factory()
    with caplog.at_level(logging.INFO, logger="mfa"):
        resp = client.get("/md?url=https://a.tld/x")
    assert resp.status_code == 502
    messages = _mfa_messages(caplog)
    assert any("Origin request failed" in m for m in messages)
    for m in messages:
        assert "\n" not in m and "\r" not in m


def test_playwright_logs_sanitize_url(app_factory, caplog):
    """The Playwright sub-resource and render-failure logs carry page URLs."""
    import asyncio

    main, _client = app_factory()

    class _Req:
        url = "http://127.0.0.1/\nFAKE forged"

    class _Route:
        request = _Req()

        async def abort(self, reason):
            pass

        async def continue_(self):
            raise AssertionError("blocked sub-resource must not continue")

    class _Browser:
        async def new_context(self, **kwargs):
            raise RuntimeError("navigation failed at https://a.tld/\nFAKE forged")

    with caplog.at_level(logging.INFO, logger="mfa"):
        asyncio.run(main._block_internal_requests(_Route()))
        assert asyncio.run(
            main._render_with_playwright_inner(_Browser(), "https://a.tld/\nx")
        ) is None
    messages = _mfa_messages(caplog)
    assert any("SSRF blocked sub-resource" in m for m in messages)
    assert any("render failed" in m for m in messages)
    for m in messages:
        assert "\n" not in m and "\r" not in m
