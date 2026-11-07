"""Adversarial review round 4: B-5, B-7, B-11 and OD-14 (band-only headers)."""

import asyncio
import socket
import time

import httpx
import pytest

from tests.conftest import (
    CLEAN_PAGE,
    EXFIL_PAGE,
    HIDDEN_TEXT_INJECTION,
    INJECTION_ARTICLE,
    html_response,
)

URL = "https://a.tld/x"
BIG_CHUNK = b"<p>" + b"x" * 497 + b"</p>"  # 504 bytes


def _streamed(pulled, chunks=100, ct="text/html; charset=utf-8", extra=None):
    async def _body():
        for _ in range(chunks):
            pulled.append(1)
            yield BIG_CHUNK

    headers = {"content-type": ct, **(extra or {})}
    return httpx.Response(200, content=_body(), headers=headers)


# ------------------------------------------------- B-5: streamed size cap


@pytest.mark.parametrize("headers", [{"X-Original-URL": URL}, None])
def test_oversize_body_stops_streaming_at_the_cap(app_factory, mock_origin, headers):
    pulled = []
    mock_origin.get(URL).mock(side_effect=lambda req: _streamed(pulled))
    _, client = app_factory(MAX_HTML_BYTES="1000")
    path = "/x" if headers else f"/{URL}"
    resp = client.get(path, headers=headers or {})
    assert resp.status_code == 413
    assert resp.content == b"Page too large for conversion"
    assert len(pulled) <= 4, f"read {len(pulled)} chunks past a 1000-byte cap"


def test_oversize_native_markdown_stops_streaming(app_factory, mock_origin):
    pulled = []
    mock_origin.get(URL).mock(
        side_effect=lambda req: _streamed(pulled, ct="text/markdown; charset=utf-8"))
    _, client = app_factory(MAX_HTML_BYTES="1000")
    assert client.get(f"/{URL}").status_code == 413
    assert len(pulled) <= 4


def test_declared_content_length_over_cap_reads_no_body(app_factory, mock_origin):
    pulled = []
    mock_origin.get(URL).mock(side_effect=lambda req: _streamed(
        pulled, extra={"content-length": "999999"}))
    _, client = app_factory(MAX_HTML_BYTES="1000")
    resp = client.get("/x", headers={"X-Original-URL": URL})
    assert resp.status_code == 413
    assert pulled == []


def test_streamed_charset_decoding_matches_httpx(app_factory, mock_origin):
    """Regression guard: decoding of the collected bytes is unchanged."""
    page = CLEAN_PAGE.replace("Example Domain</h1>", "Examplé Domain</h1>")
    mock_origin.get(URL).mock(return_value=httpx.Response(
        200, content=page.encode("iso-8859-1"),
        headers={"content-type": "text/html; charset=iso-8859-1"}))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    assert "Examplé Domain" in resp.text


def test_body_under_cap_still_converts(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(MAX_HTML_BYTES=str(len(CLEAN_PAGE.encode()) + 10))
    assert client.get(f"/{URL}").status_code == 200


# --------------------------------------------- B-7: async DNS validation


def _slow_dns(delay):
    def _resolve(host, *a, **k):
        time.sleep(delay)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
    return _resolve


def test_validate_url_async_does_not_block_the_loop(app_factory, monkeypatch):
    main, _ = app_factory()
    monkeypatch.setattr(socket, "getaddrinfo", _slow_dns(0.3))
    ticks = []

    async def _ticker():
        for _ in range(10):
            ticks.append(time.monotonic())
            await asyncio.sleep(0.02)

    async def _go():
        return await asyncio.gather(main.validate_url_async("https://slow.tld/"), _ticker())

    url, _ = asyncio.run(_go())
    assert url == "https://slow.tld/"
    assert len(ticks) == 10 and ticks[-1] - ticks[0] < 0.29, "event loop was blocked"


def test_validate_url_async_times_out(app_factory, monkeypatch):
    main, _ = app_factory(DNS_RESOLVE_TIMEOUT="0.1")
    monkeypatch.setattr(socket, "getaddrinfo", _slow_dns(1.0))
    start = time.monotonic()
    with pytest.raises(ValueError):
        asyncio.run(main.validate_url_async("https://slow.tld/"))
    assert time.monotonic() - start < 0.8


def test_validate_url_async_shares_sync_rules(app_factory, monkeypatch):
    main, _ = app_factory()
    for bad in ("ftp://a.tld/", "http:///nohost", "http://127.0.0.1/", "http://a.tld/\n"):
        with pytest.raises(ValueError):
            asyncio.run(main.validate_url_async(bad))
        with pytest.raises(ValueError):
            main.validate_url(bad)


def test_slow_dns_request_is_rejected_by_timeout(app_factory, mock_origin, monkeypatch):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(DNS_RESOLVE_TIMEOUT="0.1")
    monkeypatch.setattr(socket, "getaddrinfo", _slow_dns(1.0))
    start = time.monotonic()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 403
    assert time.monotonic() - start < 0.8


def test_dns_failure_is_validation_failure(app_factory, monkeypatch):
    def _fail(*a, **k):
        raise socket.gaierror("nope")
    _, client = app_factory()
    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    assert client.get("/x", headers={"X-Original-URL": URL}).status_code == 403


# --------------------------------------------- B-11: non-200 origin → 502


@pytest.mark.parametrize("status", [204, 304, 404, 500, 201])
def test_non_200_origin_maps_to_502(app_factory, mock_origin, status):
    mock_origin.get(URL).mock(return_value=httpx.Response(
        status, headers={"content-type": "text/html"}))
    _, client = app_factory()
    resp = client.get("/x", headers={"X-Original-URL": URL})
    assert resp.status_code == 502
    assert resp.headers["X-Origin-Status"] == str(status)
    assert resp.content == b"Origin returned an error"
    stats = client.get("/stats").json()
    assert stats["total_requests"] == 1
    assert stats["errors"] == 1


def test_non_200_native_path_maps_to_502(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=httpx.Response(
        404, text="# missing", headers={"content-type": "text/markdown"}))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 502
    assert resp.headers["X-Origin-Status"] == "404"


# --------------------------------------------- OD-14: band-only responses

_REMOVED = ("X-Injection-Score", "X-Injection-Signals")


def test_score_block_says_policy_and_carries_no_score(app_factory, mock_origin, inj_caplog):
    mock_origin.get(URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 403
    assert resp.headers["X-Injection-Blocked"] == "policy"
    for name in _REMOVED:
        assert name not in resp.headers
    line = next(r.getMessage() for r in inj_caplog.records
                if "verdict=block" in r.getMessage())
    assert "score=" in line and "score=0 " not in line
    assert "signals=-" not in line and "hidden_" in line


def test_annotated_response_carries_no_score_or_signals(app_factory, mock_origin, inj_caplog):
    mock_origin.get(URL).mock(return_value=html_response(INJECTION_ARTICLE))
    _, client = app_factory()
    for _ in range(2):  # MISS then HIT replay
        resp = client.get(f"/{URL}")
        assert resp.status_code == 200
        for name in _REMOVED:
            assert name not in resp.headers
        assert resp.headers["X-Injection-Detection"] == "on"
        assert resp.text.startswith("---\nuntrusted: true\n")
        assert "injection_score" not in resp.text
        assert "injection_signals" not in resp.text
    line = next(r.getMessage() for r in inj_caplog.records
                if "verdict=annotate" in r.getMessage())
    assert "score=" in line and "signals=" in line and "signals=-" not in line


def test_low_score_response_carries_no_score(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(EXFIL_PAGE))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    for name in _REMOVED:
        assert name not in resp.headers


def test_constant_block_reasons_unchanged(app_factory, mock_origin, monkeypatch):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory()
    monkeypatch.setattr(
        main.inj, "scan_and_defang",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    resp = client.get(f"/{URL}")
    assert resp.headers["X-Injection-Blocked"] == "detector_error"
    for name in _REMOVED:
        assert name not in resp.headers


# Independent review (round 4): the page document must get MAX_HTML_BYTES, not
# the 2 MB subresource cap, or 2-5 MB pages fail to render.
import contextlib as _ctx


@pytest.mark.parametrize("is_nav,expected_attr", [
    (True, "MAX_HTML_BYTES"), (False, "PLAYWRIGHT_SUBRESOURCE_MAX_BYTES"),
])
def test_navigation_request_uses_html_cap(monkeypatch, is_nav, expected_attr):
    import asyncio
    import app.main as m
    seen = {}

    class _Resp:
        status_code = 200
        headers = {}

    class _Client:
        @_ctx.asynccontextmanager
        async def stream(self, *a, **k):
            yield _Resp()

    class _Req:
        method = "GET"
        url = "https://example.com/"
        headers = {}

        def is_navigation_request(self):
            return is_nav

    async def _fake_read(resp, cap):
        seen["cap"] = cap
        return b""

    async def _fake_validate(url):
        return url

    monkeypatch.setattr(m, "_http_client", _Client())
    monkeypatch.setattr(m, "_read_capped", _fake_read)
    monkeypatch.setattr(m, "validate_url_async", _fake_validate)
    asyncio.run(m._fetch_subresource(_Req()))
    assert seen["cap"] == getattr(m, expected_attr)
