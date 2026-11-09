"""Adversarial review round 4, B-4: the Playwright render path.

Chromium resolves hostnames itself, so validating a URL in the route handler
and then calling ``route.continue_()`` is a DNS-rebinding TOCTOU. Every
http(s) request is instead fetched through the pinned client and fulfilled;
WebSockets and service workers, which ``page.route`` never sees, are blocked.

No real browser is launched: page, route, request and WebSocket objects are
fakes, and the origin is respx (or a refused pinned connection).
"""

import asyncio
import socket

import httpx
import pytest

URL = "https://a.tld/app.js"


class _Req:
    def __init__(self, url, method="GET", headers=None):
        self.url = url
        self.method = method
        self.headers = headers if headers is not None else {}


class _Route:
    def __init__(self, request):
        self.request = request
        self.aborted = None
        self.fulfilled = None
        self.continued = False

    async def abort(self, error_code=None):
        self.aborted = error_code

    async def fulfill(self, *, status=None, headers=None, body=None, **_k):
        self.fulfilled = {"status": status, "headers": headers, "body": body}

    async def continue_(self, **_k):
        self.continued = True


async def _with_pinned_client(main, coro_fn):
    """Run ``coro_fn`` with a pinned client owned by THIS event loop."""
    prev = main._http_client
    main._http_client = httpx.AsyncClient(
        transport=main.SSRFSafeTransport(), follow_redirects=True,
        trust_env=False, timeout=5,
    )
    try:
        return await coro_fn()
    finally:
        await main._http_client.aclose()
        main._http_client = prev


def _run_route(main, route):
    asyncio.run(_with_pinned_client(main, lambda: main._block_internal_requests(route)))
    return route


# ------------------------------------------------------------ fetch + fulfil


def test_http_subresource_is_fetched_and_fulfilled_never_continued(app_factory, mock_origin):
    origin = mock_origin.get(URL).mock(return_value=httpx.Response(
        200, content=b"console.log(1)",
        headers={"content-type": "application/javascript", "set-cookie": "s=1",
                 "x-keep": "yes"},
    ))
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req(URL, headers={
        "user-agent": "UA", "accept": "*/*", "accept-language": "en",
        "cookie": "secret=1", "authorization": "Bearer t", "x-other": "1",
    })))
    assert route.continued is False
    assert route.aborted is None
    assert route.fulfilled["status"] == 200
    assert route.fulfilled["body"] == b"console.log(1)"
    lowered = {k.lower(): v for k, v in route.fulfilled["headers"].items()}
    for dropped in ("set-cookie", "content-length", "content-encoding", "transfer-encoding"):
        assert dropped not in lowered
    assert lowered["x-keep"] == "yes"
    sent = {k.lower() for k in origin.calls.last.request.headers.keys()}
    assert "cookie" not in sent and "authorization" not in sent and "x-other" not in sent
    req_headers = origin.calls.last.request.headers
    assert req_headers["user-agent"] == "UA"
    assert req_headers["accept-language"] == "en"


def test_gzip_body_is_decoded_and_encoding_header_dropped(app_factory, mock_origin):
    import gzip
    mock_origin.get(URL).mock(return_value=httpx.Response(
        200, content=gzip.compress(b"hello world"),
        headers={"content-encoding": "gzip", "content-type": "text/plain"},
    ))
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req(URL)))
    assert route.fulfilled["body"] == b"hello world"
    assert "content-encoding" not in {k.lower() for k in route.fulfilled["headers"]}


def test_rebinding_to_loopback_after_validation_is_aborted(app_factory, monkeypatch):
    """First resolution (validation) is public, the second (connect) is
    127.0.0.1. The pinned transport refuses before dialling; no continue_."""
    main, _ = app_factory()
    answers = iter(["93.184.216.34"])

    def _rebind(host, *a, **k):
        ip = next(answers, "127.0.0.1")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _rebind)
    route = _run_route(main, _Route(_Req("http://rebind.tld/internal")))
    assert route.aborted == "blockedbyclient"
    assert route.continued is False and route.fulfilled is None


def test_internal_address_is_aborted(app_factory, monkeypatch):
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req("http://127.0.0.1:8090/health")))
    assert route.aborted == "blockedbyclient"
    assert route.continued is False


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "OPTIONS"])
def test_non_get_head_is_aborted_without_fetch(app_factory, mock_origin, method):
    origin = mock_origin.route(url=URL).mock(return_value=httpx.Response(200))
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req(URL, method=method)))
    assert route.aborted == "blockedbyclient"
    assert not origin.called


def test_head_is_fetched(app_factory, mock_origin):
    mock_origin.head(URL).mock(return_value=httpx.Response(200, headers={"x-a": "1"}))
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req(URL, method="HEAD")))
    assert route.fulfilled["status"] == 200


@pytest.mark.parametrize("url", ["ftp://a.tld/x", "ws://a.tld/x", "file:///etc/passwd",
                                 "chrome://settings"])
def test_other_schemes_are_aborted(app_factory, url):
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req(url)))
    assert route.aborted == "blockedbyclient"
    assert route.continued is False


@pytest.mark.parametrize("url", ["data:text/plain,hi", "blob:https://a.tld/uuid"])
def test_local_schemes_may_continue(app_factory, url):
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req(url)))
    assert route.continued is True


def test_oversize_subresource_is_aborted_and_stream_stops(app_factory, mock_origin):
    pulled = []

    async def _body():
        for _ in range(100):
            pulled.append(1)
            yield b"x" * 100

    mock_origin.get(URL).mock(return_value=httpx.Response(200, content=_body()))
    main, _ = app_factory(PLAYWRIGHT_SUBRESOURCE_MAX_BYTES="250")
    route = _run_route(main, _Route(_Req(URL)))
    assert route.aborted == "blockedbyclient"
    assert route.fulfilled is None
    assert len(pulled) <= 4


def test_declared_oversize_subresource_is_aborted(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=httpx.Response(
        200, content=b"x" * 10, headers={"content-length": "999999"}))
    main, _ = app_factory(PLAYWRIGHT_SUBRESOURCE_MAX_BYTES="250")
    route = _run_route(main, _Route(_Req(URL)))
    assert route.aborted == "blockedbyclient"


def test_fetch_error_is_aborted(app_factory, mock_origin):
    mock_origin.get(URL).mock(side_effect=httpx.ConnectError("refused"))
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req(URL)))
    assert route.aborted == "blockedbyclient"


def test_redirect_is_handed_to_the_browser_not_followed(app_factory, mock_origin):
    """The browser must see the hop so page.url (F-C4) stays truthful and the
    next hop re-enters this handler and the pinned client."""
    mock_origin.get(URL).mock(return_value=httpx.Response(
        302, headers={"location": "https://evil.tld/x"}))
    evil = mock_origin.get("https://evil.tld/x").mock(return_value=httpx.Response(200))
    main, _ = app_factory()
    route = _run_route(main, _Route(_Req(URL)))
    assert route.fulfilled["status"] == 302
    assert route.fulfilled["headers"]["location"] == "https://evil.tld/x"
    assert not evil.called


def test_blocked_url_is_logged_sanitised(app_factory, caplog):
    import logging
    main, _ = app_factory()
    with caplog.at_level(logging.WARNING, logger="mfa"):
        _run_route(main, _Route(_Req("http://127.0.0.1/\nFORGED")))
    msgs = [r.getMessage() for r in caplog.records if r.name == "mfa"]
    assert any("SSRF blocked sub-resource" in m for m in msgs)
    assert all("\n" not in m for m in msgs)


def test_no_client_aborts(app_factory):
    main, _ = app_factory()
    prev, main._http_client = main._http_client, None
    try:
        route = _Route(_Req(URL))
        asyncio.run(main._block_internal_requests(route))
    finally:
        main._http_client = prev
    assert route.aborted == "blockedbyclient"


# ------------------------------------------- context, WebSockets, SW, popups


class _WS:
    url = "wss://a.tld/socket"

    def __init__(self):
        self.closed = False
        self.connected = False

    async def close(self, **_k):
        self.closed = True

    def connect_to_server(self):
        self.connected = True


class _Page:
    def __init__(self, url="https://a.tld/"):
        self.url = url
        self.closed = False

    async def goto(self, *_a, **_k):
        return None

    async def wait_for_timeout(self, *_a, **_k):
        return None

    async def content(self):
        return "<html></html>"

    async def close(self):
        self.closed = True


class _Context:
    def __init__(self):
        self.page = _Page()
        self.routes = []
        self.ws_routes = []
        self.handlers = {}
        self.pages_before_handler = None
        self.closed = False

    async def route(self, pattern, handler):
        self.routes.append((pattern, handler))

    async def route_web_socket(self, pattern, handler):
        self.ws_routes.append((pattern, handler))

    async def new_page(self, **_k):
        # The guard must already be on the context when the page is created.
        self.guard_installed_first = bool(self.routes) and bool(self.ws_routes)
        return self.page

    def on(self, event, handler):
        self.handlers[event] = handler

    async def close(self):
        self.closed = True


class _Browser:
    """Fails the test if the render path goes back to a bare ``new_page``:
    page-level routes do not cover popups (security review 2026-11-10, H9)."""

    def __init__(self):
        self.context = _Context()
        self.kwargs = None

    async def new_context(self, **kwargs):
        self.kwargs = kwargs
        return self.context


def test_render_blocks_service_workers_and_websockets(app_factory):
    main, _ = app_factory()
    browser = _Browser()
    result = asyncio.run(main._render_with_playwright_inner(browser, "https://a.tld/"))
    assert result == ("<html></html>", "https://a.tld/")
    assert browser.kwargs["service_workers"] == "block"
    ctx = browser.context
    assert ctx.routes == [("**/*", main._block_internal_requests)]
    assert [p for p, _ in ctx.ws_routes] == ["**/*"]
    assert ctx.guard_installed_first is True
    assert ctx.closed is True
    ws = _WS()
    asyncio.run(ctx.ws_routes[0][1](ws))
    assert ws.closed is True
    assert ws.connected is False


def test_render_closes_popups(app_factory):
    """H9: any extra page the context emits is closed, never rendered."""
    main, _ = app_factory()
    browser = _Browser()
    asyncio.run(main._render_with_playwright_inner(browser, "https://a.tld/"))
    handler = browser.context.handlers["page"]
    popup = _Page(url="http://127.0.0.1:8090/health")
    asyncio.run(handler(popup))
    assert popup.closed is True
    # The page being rendered is not treated as a popup.
    assert browser.context.page.closed is False


def test_popup_close_failure_is_swallowed(app_factory):
    main, _ = app_factory()

    class _Gone(_Page):
        async def close(self):
            raise RuntimeError("Target closed")

    asyncio.run(main._close_extra_page(_Gone()))


def test_render_fails_closed_when_websocket_guard_cannot_install(app_factory):
    main, _ = app_factory()

    class _OldContext(_Context):
        route_web_socket = None

    browser = _Browser()
    browser.context = _OldContext()
    assert asyncio.run(main._render_with_playwright_inner(browser, "https://a.tld/")) is None
    assert browser.context.closed is True


def test_render_fails_closed_without_browser_contexts(app_factory):
    """A browser object that cannot give an isolated context renders nothing."""
    main, _ = app_factory()

    class _NoContext:
        async def new_page(self, **_k):
            raise AssertionError("page-level guard must not be used")

    assert asyncio.run(main._render_with_playwright_inner(_NoContext(), "https://a.tld/")) is None
