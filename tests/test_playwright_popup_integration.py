"""Security review 2026-11-10, H9: popups must not escape the render guard.

``page.route`` covers one page. A popup is a second page in the same browser
context, so with page-level routes Chromium resolved and dialled the popup's
requests itself, past ``validate_url_async`` and the pinned client. The guard
now lives on the context and every extra page is closed.

This file launches a REAL Chromium. It skips when no browser is installed
(``playwright install chromium``). The rendered page is served by respx
through the pinned client; the popup target is a real loopback listener, which
the guard must never let the browser reach.
"""

import asyncio
import http.server
import threading

import httpx
import pytest

PAGE_URL = "http://page.test/"


class _Hits(http.server.BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self):  # noqa: N802 - stdlib handler name
        type(self).hits.append(self.path)
        body = b"<html><body>internal</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_a):
        return None


@pytest.fixture
def internal_listener():
    """A loopback HTTP server standing in for an internal service."""
    _Hits.hits = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Hits)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", _Hits.hits
    finally:
        server.shutdown()
        server.server_close()


def _popup_page(target: str) -> str:
    return (
        "<!DOCTYPE html><html><head><title>t</title></head><body><p>popup test</p>"
        f"<script>window.open({target + '/popup'!r});"
        f"window.open({target + '/popup2'!r}, '_blank', 'noopener');</script>"
        "</body></html>"
    )


async def _legacy_render(main, browser, url):
    """The pre-fix shape: guard routes installed on the page only."""
    page = await browser.new_page(
        user_agent="MarkdownForAgents/1.0 (Playwright)", service_workers="block",
    )
    try:
        await page.route("**/*", main._block_internal_requests)
        await page.route_web_socket("**/*", main._refuse_web_socket)
        await page.goto(url, wait_until="networkidle", timeout=15000)
        await page.wait_for_timeout(1000)
        return await page.content(), page.url or ""
    finally:
        await page.close()


def _drive(main, render):
    """Launch Chromium and run ``render(browser)`` with a pinned client."""
    playwright_api = pytest.importorskip("playwright.async_api")

    async def _go():
        async with playwright_api.async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(
                    args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
                )
            except Exception as exc:
                pytest.skip(f"Chromium is not installed for Playwright: {exc}")
            prev = main._http_client
            main._http_client = httpx.AsyncClient(
                transport=main.SSRFSafeTransport(), follow_redirects=True,
                trust_env=False, timeout=5,
            )
            try:
                return await render(browser), len(browser.contexts)
            finally:
                await main._http_client.aclose()
                main._http_client = prev
                await browser.close()

    return asyncio.run(_go())


def _serve_page(mock_origin, target):
    mock_origin.get(PAGE_URL).mock(return_value=httpx.Response(
        200, html=_popup_page(target),
        headers={"content-type": "text/html; charset=utf-8"},
    ))


def test_popup_never_reaches_an_internal_address(app_factory, mock_origin, internal_listener):
    target, hits = internal_listener
    _serve_page(mock_origin, target)
    main, _ = app_factory()
    result, open_contexts = _drive(
        main, lambda browser: main._render_with_playwright_inner(browser, PAGE_URL))
    assert result is not None
    html, final_url = result
    assert "popup test" in html
    assert final_url == PAGE_URL
    assert hits == []
    # The per-render context is closed, taking any popup with it.
    assert open_contexts == 0


def test_page_level_guard_alone_lets_the_popup_through(app_factory, mock_origin,
                                                      internal_listener):
    """Canary: proves the test above has teeth. With the guard on the page
    only (the shape before the fix) the same popup reaches the listener."""
    target, hits = internal_listener
    _serve_page(mock_origin, target)
    main, _ = app_factory()
    _drive(main, lambda browser: _legacy_render(main, browser, PAGE_URL))
    assert any(path.startswith("/popup") for path in hits)
