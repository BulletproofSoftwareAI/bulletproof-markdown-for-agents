"""B-3 / B-9 — redirect trust compares scheme and effective port, not host alone.

B-3: a trusted `https://trusted.io/x` that 302s to `http://trusted.io:8081/evil`
kept trust because only the host was compared, and was served unscanned.
Trust now survives a redirect only when the final URL has the same scheme and
the same effective port (80/443 defaults resolved) as the origin; an
https->http downgrade always revokes.

B-9: a hop between two hosts that are BOTH in INJECTION_TRUSTED_HOSTS
(trusted.io -> www.trusted.io) used to revoke trust. It now keeps trust,
provided the B-3 scheme/port rule holds.
"""

import httpx
import pytest

from tests.conftest import CLEAN_PAGE, HIDDEN_TEXT_INJECTION, html_response
from tests.test_redirect_trust import THIN_PAGE, _install_fake_browser

TRUSTED = "https://trusted.io/page"
BOTH = "trusted.io,www.trusted.io"


def _redirect(location: str, status: int = 302):
    return httpx.Response(status, headers={"location": location})


def _fetch(app_factory, mock_origin, target, page, trusted_hosts="trusted.io",
           origin=TRUSTED):
    mock_origin.get(origin).mock(return_value=_redirect(target))
    mock_origin.get(target).mock(return_value=html_response(page))
    _, client = app_factory(INJECTION_TRUSTED_HOSTS=trusted_hosts)
    return client.get("/", headers={"X-Original-URL": origin})


# ------------------------------------------------------------------- B-3


def test_downgrade_to_http_other_port_is_scanned(app_factory, mock_origin, inj_caplog):
    """The exact B-3 reproduction."""
    resp = _fetch(app_factory, mock_origin, "http://trusted.io:8081/evil",
                  HIDDEN_TEXT_INJECTION)
    assert resp.status_code == 403, "downgraded redirect kept trust"
    assert resp.content == b""
    assert "trust_revoked" in inj_caplog.text


def test_https_to_http_same_host_default_port_revokes(app_factory, mock_origin, inj_caplog):
    resp = _fetch(app_factory, mock_origin, "http://trusted.io/page", HIDDEN_TEXT_INJECTION)
    assert resp.status_code == 403
    assert "reason=scheme_changed" in inj_caplog.text


def test_https_to_http_clean_content_is_scanned_not_bypassed(app_factory, mock_origin):
    resp = _fetch(app_factory, mock_origin, "http://trusted.io/page", CLEAN_PAGE)
    assert resp.status_code == 200
    assert resp.headers["X-Injection-Detection"] == "on"


def test_same_scheme_other_port_revokes(app_factory, mock_origin, inj_caplog):
    resp = _fetch(app_factory, mock_origin, "https://trusted.io:8443/x", HIDDEN_TEXT_INJECTION)
    assert resp.status_code == 403
    assert "reason=port_changed" in inj_caplog.text


def test_explicit_default_port_is_the_same_port(app_factory, mock_origin):
    """https://host:443 IS https://host — default ports are resolved."""
    resp = _fetch(app_factory, mock_origin, "https://trusted.io:443/page/",
                  HIDDEN_TEXT_INJECTION)
    assert resp.status_code == 200
    assert resp.headers["X-Injection-Detection"] == "bypassed"


def test_revocation_log_keeps_the_existing_shape(app_factory, mock_origin, inj_caplog):
    _fetch(app_factory, mock_origin, "http://trusted.io:8081/evil", CLEAN_PAGE)
    line = next(r.getMessage() for r in inj_caplog.records
                if "trust_revoked" in r.getMessage())
    assert line.startswith("trust_revoked reason=")
    for key in ("mode=header", "from=trusted.io", "to=trusted.io", "urlhash="):
        assert key in line


def test_playwright_downgrade_revokes_trust(app_factory, mock_origin, monkeypatch, inj_caplog):
    """The browser path goes through the same check via _PlaywrightFinal."""
    mock_origin.get(TRUSTED).mock(return_value=html_response(THIN_PAGE))
    main, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    _install_fake_browser(monkeypatch, main, "http://trusted.io:8081/evil",
                          HIDDEN_TEXT_INJECTION)
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 403
    assert "reason=scheme_changed" in inj_caplog.text


class _Resp:
    def __init__(self, url):
        self.url = httpx.URL(url)


@pytest.mark.parametrize("origin, final, keeps", [
    ("https://trusted.io/x", "https://trusted.io/y", True),
    ("https://trusted.io/x", "https://trusted.io:443/y", True),
    ("http://trusted.io/x", "http://trusted.io:80/y", True),
    ("https://trusted.io:8443/x", "https://trusted.io:8443/y", True),
    ("https://trusted.io/x", "http://trusted.io/y", False),          # downgrade
    ("https://trusted.io/x", "http://trusted.io:443/y", False),      # downgrade, same port
    ("https://trusted.io/x", "https://trusted.io:8443/y", False),    # port change
    ("https://trusted.io:8443/x", "https://trusted.io/y", False),    # port change
    # http->https upgrade on default ports is the canonical redirect: keeps trust.
    ("http://trusted.io/x", "https://trusted.io/y", True),
    # ...but an upgrade onto a non-default port is a different service.
    ("http://trusted.io/x", "https://trusted.io:8443/y", False),
    ("http://trusted.io:8080/x", "https://trusted.io/y", False),
    # upgrade that also changes to an untrusted host still revokes.
    ("http://trusted.io/x", "https://evil.example/y", False),
])
def test_revalidate_trust_scheme_and_port_matrix(app_factory, origin, final, keeps):
    main, _ = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    trusted, scan_enabled = main._revalidate_trust(origin, _Resp(final), "header", True, False)
    assert trusted is keeps
    assert scan_enabled is (not keeps)


# ------------------------------------------------------------------- B-9


def test_redirect_between_two_trusted_hosts_keeps_trust(app_factory, mock_origin):
    resp = _fetch(app_factory, mock_origin, "https://www.trusted.io/page",
                  HIDDEN_TEXT_INJECTION, trusted_hosts=BOTH)
    assert resp.status_code == 200
    assert resp.headers["X-Injection-Detection"] == "bypassed"


def test_trusted_to_trusted_host_with_downgrade_revokes(app_factory, mock_origin):
    resp = _fetch(app_factory, mock_origin, "http://www.trusted.io/page",
                  HIDDEN_TEXT_INJECTION, trusted_hosts=BOTH)
    assert resp.status_code == 403


def test_trusted_to_trusted_host_with_other_port_revokes(app_factory, mock_origin):
    resp = _fetch(app_factory, mock_origin, "https://www.trusted.io:8443/page",
                  HIDDEN_TEXT_INJECTION, trusted_hosts=BOTH)
    assert resp.status_code == 403


def test_trusted_to_untrusted_subdomain_still_revokes(app_factory, mock_origin, inj_caplog):
    """B-9 widens to TRUSTED hosts only; cdn.trusted.io is not one."""
    resp = _fetch(app_factory, mock_origin, "https://cdn.trusted.io/x",
                  HIDDEN_TEXT_INJECTION, trusted_hosts=BOTH)
    assert resp.status_code == 403
    assert "reason=host_changed" in inj_caplog.text


def test_playwright_navigation_between_trusted_hosts_keeps_trust(
    app_factory, mock_origin, monkeypatch
):
    mock_origin.get(TRUSTED).mock(return_value=html_response(THIN_PAGE))
    main, client = app_factory(INJECTION_TRUSTED_HOSTS=BOTH)
    _install_fake_browser(monkeypatch, main, "https://www.trusted.io/page",
                          HIDDEN_TEXT_INJECTION)
    resp = client.get("/", headers={"X-Original-URL": TRUSTED})
    assert resp.status_code == 200
    assert resp.headers["X-Markdown-Source"] == "rendered"
    assert resp.headers["X-Injection-Detection"] == "bypassed"
