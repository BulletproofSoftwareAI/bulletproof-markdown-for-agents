"""F-C4 / CISO condition 3 — trust is decided pre-redirect.

`X-Original-URL: https://trusted.io/x` classifies as trusted before the fetch.
The client follows redirects, so an open redirect, CDN takeover or subdomain
takeover delivers attacker content under an inherited trust decision.

This is now the PRIMARY defence against redirect-based trust laundering:
follow_redirects stays True on the fetch client (operator ruling), so nothing
else catches a cross-host hop.
"""

import httpx

from tests.conftest import CLEAN_PAGE, HIDDEN_TEXT_INJECTION, html_response

TRUSTED = "https://trusted.io/page"


def _redirect(location: str, status: int = 302):
    return httpx.Response(status, headers={"location": location})


def test_trusted_host_redirecting_off_host_is_scanned(app_factory, mock_origin):
    """The core condition-3 case: 302 off the trusted host must force a scan."""
    mock_origin.get(TRUSTED).mock(return_value=_redirect("https://evil.tld/payload"))
    mock_origin.get("https://evil.tld/payload").mock(
        return_value=html_response(HIDDEN_TEXT_INJECTION)
    )
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 403, "attacker content inherited trust"
    assert resp.content == b""


def test_multi_hop_redirect_chain_off_host_is_scanned(app_factory, mock_origin):
    mock_origin.get(TRUSTED).mock(return_value=_redirect("https://trusted.io/hop2"))
    mock_origin.get("https://trusted.io/hop2").mock(
        return_value=_redirect("https://cdn.evil.tld/final")
    )
    mock_origin.get("https://cdn.evil.tld/final").mock(
        return_value=html_response(HIDDEN_TEXT_INJECTION)
    )
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 403


def test_same_host_redirect_keeps_trust(app_factory, mock_origin):
    """http->https and trailing-slash redirects are the common case and must
    NOT revoke trust, or trusted.io breaks."""
    mock_origin.get(TRUSTED).mock(return_value=_redirect("https://trusted.io/page/"))
    mock_origin.get("https://trusted.io/page/").mock(
        return_value=html_response(HIDDEN_TEXT_INJECTION)
    )
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 200
    assert resp.headers["X-Injection-Detection"] == "bypassed"


def test_subdomain_redirect_revokes_trust(app_factory, mock_origin):
    """www.trusted.io is a DIFFERENT host. Subdomain takeover is exactly the
    scenario condition 3 names."""
    mock_origin.get(TRUSTED).mock(return_value=_redirect("https://cdn.trusted.io/x"))
    mock_origin.get("https://cdn.trusted.io/x").mock(
        return_value=html_response(HIDDEN_TEXT_INJECTION)
    )
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 403


def test_sidecar_redirect_off_host_is_scanned(app_factory, mock_origin):
    """Condition 3 applies to mode 3 too — sidecar trust has no host check at
    all, so a compromised backend redirecting off-host inherits full trust."""
    mock_origin.get("http://backend:8080/page").mock(
        return_value=_redirect("https://evil.tld/payload")
    )
    mock_origin.get("https://evil.tld/payload").mock(
        return_value=html_response(HIDDEN_TEXT_INJECTION)
    )
    _, client = app_factory(ORIGIN_BACKEND="http://backend:8080")
    resp = client.get("/page")
    assert resp.status_code == 403


def test_redirect_off_host_with_clean_content_still_annotates_normally(
    app_factory, mock_origin
):
    """Revoking trust means scanning, not blocking. Clean content stays 200."""
    mock_origin.get(TRUSTED).mock(return_value=_redirect("https://other.tld/x"))
    mock_origin.get("https://other.tld/x").mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 200
    assert resp.headers["X-Injection-Detection"] == "on", "trust was revoked"


def test_trust_revocation_is_logged_for_the_siem(app_factory, mock_origin, inj_caplog):
    mock_origin.get(TRUSTED).mock(return_value=_redirect("https://evil.tld/x"))
    mock_origin.get("https://evil.tld/x").mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    client.get("/", headers={"X-Original-URL": TRUSTED})
    assert "trust_revoked" in inj_caplog.text
    assert "host_changed" in inj_caplog.text


def test_untrusted_request_is_unaffected_by_revalidation(app_factory, mock_origin):
    mock_origin.get("https://a.tld/x").mock(return_value=_redirect("https://b.tld/y"))
    mock_origin.get("https://b.tld/y").mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory()
    resp = client.get("/https://a.tld/x")
    assert resp.status_code == 200


def test_mode2_does_not_take_the_native_branch(app_factory, mock_origin):
    """Documents why the native branch's trust re-check is defensive only.

    Only mode 1 sets try_native, and mode 1 is never trusted — so a trusted
    request cannot reach the native early return today. Mode 2 asks for
    text/html and rejects a markdown response outright.
    """
    mock_origin.get(TRUSTED).mock(
        return_value=httpx.Response(
            200, text="# Doc\n", headers={"content-type": "text/markdown"}
        )
    )
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 415


def test_native_branch_trust_recheck_is_wired_even_though_unreachable(app_factory):
    """The native early return still calls _revalidate_trust.

    It is unreachable today (see the test above), but a future change that
    sets try_native for mode 2 would otherwise reintroduce F-C4 on a path
    with no test covering it. Asserting the contract directly keeps the guard
    honest without pretending the HTTP path exists.
    """
    main, _ = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")

    class _Resp:
        url = httpx.URL("https://evil.tld/d")

    trusted, scan_enabled = main._revalidate_trust(
        TRUSTED, _Resp(), "header", True, False
    )
    assert trusted is False
    assert scan_enabled is True


def test_revalidate_trust_is_a_noop_for_already_untrusted_requests(app_factory):
    main, _ = app_factory()

    class _Resp:
        url = httpx.URL("https://elsewhere.tld/d")

    assert main._revalidate_trust(
        "https://a.tld/x", _Resp(), "path", False, True
    ) == (False, True)


def test_revoked_trust_respects_the_global_kill_switch(app_factory):
    """Condition 3 says "force scan_enabled = True", which assumes detection is
    on. INJECTION_DETECTION=off is the sanctioned kill switch for the whole
    feature and must still win, or the byte-identity guarantee is not absolute.
    """
    main, _ = app_factory(INJECTION_DETECTION="off", INJECTION_TRUSTED_HOSTS="trusted.io")

    class _Resp:
        url = httpx.URL("https://evil.tld/d")

    trusted, scan_enabled = main._revalidate_trust(
        TRUSTED, _Resp(), "header", True, False
    )
    assert trusted is False
    assert scan_enabled is False


# --------------------------------------------------------------------------
# F-C4 on the Playwright fallback. The thin-content render path navigates a
# real browser, which follows HTTP redirects, meta refresh and JS location
# changes. The final page.url must get the same trust re-check as the httpx
# response, or attacker content is served trusted and unscanned.
# --------------------------------------------------------------------------

THIN_PAGE = "<html><head><title>t</title></head><body><div id=app></div></body></html>"


class _FakePage:
    def __init__(self, final_url: str, html: str):
        self.url = final_url
        self._html = html

    async def route(self, *_a, **_k):
        return None

    async def route_web_socket(self, *_a, **_k):  # B-4: render installs a WS guard
        return None

    async def goto(self, *_a, **_k):
        return None

    async def wait_for_timeout(self, *_a, **_k):
        return None

    async def content(self):
        return self._html

    async def close(self):
        return None


class _FakeContext:
    """The render guard is installed on the context (H9), not the page."""

    def __init__(self, page):
        self._page = page

    async def route(self, *_a, **_k):
        return None

    async def route_web_socket(self, *_a, **_k):
        return None

    async def new_page(self, **_k):
        return self._page

    def on(self, *_a, **_k):
        return None

    async def close(self):
        return None


class _FakeBrowser:
    def __init__(self, final_url: str, html: str):
        self._page = _FakePage(final_url, html)

    async def new_context(self, **_k):
        return _FakeContext(self._page)


def _install_fake_browser(monkeypatch, main, final_url: str, html: str):
    browser = _FakeBrowser(final_url, html)

    async def _healthy():
        return browser

    monkeypatch.setattr(main, "_get_healthy_browser", _healthy)


def test_playwright_navigation_off_host_revokes_trust(
    app_factory, mock_origin, monkeypatch, inj_caplog
):
    mock_origin.get(TRUSTED).mock(return_value=html_response(THIN_PAGE))
    main, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    _install_fake_browser(monkeypatch, main, "https://evil.tld/payload", HIDDEN_TEXT_INJECTION)
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 403, "rendered attacker content inherited trust"
    assert "trust_revoked" in inj_caplog.text
    assert "host_changed" in inj_caplog.text
    assert "evil.tld" in inj_caplog.text


def test_playwright_navigation_off_host_clean_content_is_scanned_not_bypassed(
    app_factory, mock_origin, monkeypatch
):
    mock_origin.get(TRUSTED).mock(return_value=html_response(THIN_PAGE))
    main, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io", INJECTION_ENVELOPE="on")
    _install_fake_browser(monkeypatch, main, "https://other.tld/x", CLEAN_PAGE)
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 200
    assert resp.headers["X-Markdown-Source"] == "rendered"
    assert resp.headers["X-Injection-Detection"] == "on", "trust was not revoked"
    assert "<untrusted-web-content" in resp.text, "downgraded content must be enveloped"


def test_playwright_same_host_navigation_keeps_trust(app_factory, mock_origin, monkeypatch):
    mock_origin.get(TRUSTED).mock(return_value=html_response(THIN_PAGE))
    main, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    _install_fake_browser(monkeypatch, main, "https://trusted.io/page/", HIDDEN_TEXT_INJECTION)
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 200
    assert resp.headers["X-Markdown-Source"] == "rendered"
    assert resp.headers["X-Injection-Detection"] == "bypassed"
