"""A page URL's credentials and query string never reach a log line (1.2.1).

The a2a-gateway (1.4.1) refuses a URL with userinfo and records a page URL as
``scheme://host[:port]/path`` with the query as ``?[redacted]``, but it hands
the converter the full URL, and the converter logged it: in uvicorn's access
line (``/md?url=<the page URL>``), in the ``mfa-injection`` line's ``url=``
field, in exception text (Playwright quotes the URL it was navigating to) and
in several per-request lines. Now:

* a URL with userinfo is refused with a 400 before it is fetched or logged;
* every log site names a URL only in the gateway's form (``inj.redact_url``);
* uvicorn's access line shows the request target in that form;
* the handlers the module creates cut any URL still found in a message or an
  exception's text to that form.
"""

import importlib
import logging
import sys
from urllib.parse import urlencode

import httpx
import pytest
from uvicorn.protocols.utils import get_path_with_query_string

from app import injection as inj
from tests.conftest import CLEAN_PAGE, HIDDEN_TEXT_INJECTION, html_response

HOST = "pages.example.org"
USERINFO_URL = f"https://user:secret@{HOST}/p?token=SECRET123"
QUERY_URL = f"https://{HOST}/p?token=SECRET123"
LOGGED = f"https://{HOST}/p?[redacted]"
SECRETS = ("SECRET123", "secret", "user:secret")


def _request(client, how: str, url: str):
    if how == "md":
        return client.get("/md", params={"url": url})
    if how == "path":
        return client.get(f"/{url}")
    return client.get("/", headers={"X-Original-URL": url})


def _all_log_text(caplog, inj_caplog) -> str:
    lines = [f"{r.name}: {r.getMessage()}" for r in caplog.records]
    lines += [f"mfa-injection: {r.getMessage()}" for r in inj_caplog.records]
    return "\n".join(lines)


def _assert_no_secret(text: str, where: str) -> None:
    for secret in SECRETS:
        assert secret not in text, f"{secret!r} in {where}:\n{text}"


def _assert_response_clean(resp) -> None:
    _assert_no_secret("\n".join(f"{k}: {v}" for k, v in resp.headers.items()),
                      "response headers")
    _assert_no_secret(resp.text, "response body")


# ------------------------------------------------------------- userinfo


@pytest.mark.parametrize("how", ["md", "path", "header"])
def test_url_with_userinfo_is_refused_before_fetch_and_never_logged(
        app_factory, mock_origin, caplog, inj_caplog, how):
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = _request(client, how, USERINFO_URL)
    assert resp.status_code == 400
    assert resp.text == "Bad Request: URLs with credentials (user:password@) are refused"
    assert not route.called
    assert len(main._cache) == 0
    _assert_response_clean(resp)
    text = _all_log_text(caplog, inj_caplog)
    assert "URL validation rejected request: URL carries credentials (userinfo)" in text
    _assert_no_secret(text, "log records")


@pytest.mark.parametrize("url", [
    f"https://user@{HOST}/p",
    f"https://@{HOST}/p",
    f"https://user:secret@{HOST}",
    f"http://user:secret@{HOST}:8080/p#frag",
])
def test_every_userinfo_shape_is_refused(app_factory, mock_origin, url):
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    assert client.get("/md", params={"url": url}).status_code == 400
    assert not route.called


def test_an_at_sign_in_the_path_or_query_is_not_userinfo(app_factory, mock_origin):
    url = f"https://{HOST}/@team/p?mail=a@b.example"
    mock_origin.get(url).mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    assert client.get("/md", params={"url": url}).status_code == 200


def test_a_password_parsed_as_the_port_is_refused_and_never_logged(
        app_factory, mock_origin, caplog, inj_caplog):
    """``https://user:secret/p`` has no "@": urlsplit reads ``secret`` as the
    port, and Python's and httpx's errors quote it."""
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = client.get("/md", params={"url": "https://user:secret/p?token=SECRET123"})
    assert resp.status_code == 403
    assert not route.called
    _assert_response_clean(resp)
    _assert_no_secret(_all_log_text(caplog, inj_caplog), "log records")


# --------------------------------------------------------- query string


@pytest.mark.parametrize("how", ["md", "path", "header"])
def test_query_token_is_fetched_but_never_logged_or_echoed(
        app_factory, mock_origin, caplog, inj_caplog, how):
    route = mock_origin.get(QUERY_URL).mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = _request(client, how, QUERY_URL)
    assert resp.status_code == 200
    assert route.called  # the origin still gets its token
    assert "for use in illustrative examples" in resp.text
    _assert_response_clean(resp)
    _assert_no_secret(_all_log_text(caplog, inj_caplog), "log records")
    _assert_no_secret(client.get("/stats").text, "/stats")


def test_injection_line_names_the_url_in_the_gateway_form(
        app_factory, mock_origin, caplog, inj_caplog):
    mock_origin.get(QUERY_URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = client.get("/md", params={"url": QUERY_URL})
    assert resp.status_code in (200, 403)
    lines = [r.getMessage() for r in inj_caplog.records if "verdict=" in r.getMessage()]
    assert lines, "the page must produce an mfa-injection line"
    assert all(f"url={LOGGED}" in line for line in lines), lines
    _assert_no_secret(_all_log_text(caplog, inj_caplog), "log records")


def test_empty_conversion_line_names_the_url_in_the_gateway_form(
        app_factory, mock_origin, caplog, inj_caplog):
    mock_origin.get(QUERY_URL).mock(return_value=html_response("<html><body></body></html>"))
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = client.get("/md", params={"url": QUERY_URL})
    assert resp.status_code == 422
    assert (f"All conversion methods produced no output for {LOGGED}"
            in [r.getMessage() for r in caplog.records])
    _assert_no_secret(_all_log_text(caplog, inj_caplog), "log records")


def test_origin_error_quoting_the_url_is_redacted(app_factory, mock_origin, caplog, inj_caplog):
    mock_origin.get(QUERY_URL).mock(side_effect=httpx.ConnectError(
        f'connect failed for "{USERINFO_URL}" and {QUERY_URL}'))
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = client.get("/md", params={"url": QUERY_URL})
    assert resp.status_code == 502
    _assert_response_clean(resp)
    failed = [r.getMessage() for r in caplog.records
              if r.getMessage().startswith("Origin request failed")]
    assert len(failed) == 1
    assert inj.sanitize_log_value(LOGGED) in failed[0]
    _assert_no_secret(_all_log_text(caplog, inj_caplog), "log records")


def test_playwright_style_exception_text_is_redacted(app_factory):
    main, _client = app_factory()
    exc = RuntimeError(
        f"Page.goto: net::ERR_NAME_NOT_RESOLVED at {QUERY_URL}\nCall log:\n"
        f'  - navigating to "{USERINFO_URL}", waiting until "networkidle"')
    text = main._log_exc(exc)
    _assert_no_secret(text, "_log_exc")
    assert inj.sanitize_log_value(LOGGED) in text


# ------------------------------------------------------------ access log


@pytest.mark.parametrize("path, query, logged", [
    ("/md", urlencode({"url": USERINFO_URL}).encode(), "/md?[redacted]"),
    ("/md", urlencode({"url": QUERY_URL}).encode(), "/md?[redacted]"),
    (f"/https://user:secret@{HOST}/p", b"token=SECRET123", "/" + LOGGED),
    (f"/https://{HOST}/p", b"token=SECRET123", "/" + LOGGED),
    (f"/https://{HOST}/p?token=SECRET123", b"", "/" + LOGGED),  # %3F in the raw path
    ("/health", b"", "/health"),
])
def test_uvicorn_access_line_shows_the_target_in_the_gateway_form(
        app_factory, caplog, path, query, logged):
    """The exact call uvicorn makes for every request (h11 and httptools)."""
    app_factory()
    scope = {"path": path, "query_string": query}
    with caplog.at_level(logging.INFO, logger="uvicorn.access"):
        logging.getLogger("uvicorn.access").info(
            '%s - "%s %s HTTP/%s" %d', "203.0.113.9:5000", "GET",
            get_path_with_query_string(scope), "1.1", 200)
    [record] = [r for r in caplog.records if r.name == "uvicorn.access"]
    assert record.getMessage() == f'203.0.113.9:5000 - "GET {logged} HTTP/1.1" 200'
    _assert_no_secret(record.getMessage(), "access line")


def test_access_filter_is_installed_once_across_reloads():
    import app.main as main
    main = importlib.reload(importlib.reload(main))
    filters = [f for f in logging.getLogger("uvicorn.access").filters
               if type(f).__name__ == "_RedactAccessLine"]
    assert len(filters) == 1 and isinstance(filters[0], main._RedactAccessLine)


# ------------------------------------------------- last line of defence


def test_module_handlers_redact_any_url_in_message_and_traceback(app_factory):
    main, _client = app_factory()
    for handler in (main._inj_handler, main._inj_err_handler,
                    *logging.getLogger().handlers):
        if handler.__class__ is logging.StreamHandler:
            assert any(isinstance(f, main._RedactUrlsInRecord) for f in handler.filters)
    try:
        raise ValueError(f"boom while reading {USERINFO_URL}")
    except ValueError:
        exc_info = sys.exc_info()
    record = logging.LogRecord("mfa", logging.ERROR, __file__, 1,
                               "unexpected for %s", (QUERY_URL,), exc_info)
    assert main._RedactUrlsInRecord().filter(record)
    formatted = logging.Formatter("%(message)s").format(record)
    # ("secret" alone is in this file's name, which the traceback shows.)
    assert "SECRET123" not in formatted and "user:secret" not in formatted, formatted
    assert f"unexpected for {LOGGED}" in formatted
    assert f"boom while reading {LOGGED}" in formatted


# ------------------------------------------------------------- the form


@pytest.mark.parametrize("url, logged", [
    # The a2a-gateway's own recorded_url cases.
    ("https://[2001:db8::1]/p?q=1", "https://[2001:db8::1]/p?[redacted]"),
    ("https://Pages.Example.com:8443/a/b#frag", "https://Pages.Example.com:8443/a/b"),
    ("http://pages.example.com", "http://pages.example.com"),
    # Never userinfo, never a non-numeric port, never a raw control character.
    (USERINFO_URL, LOGGED),
    ("https://user:secret/p?x=1", "https://user/p?[redacted]"),
    ("https://h.example/a b\x01c\x7f", "https://h.example/a%20b%01c%7F"),
    ("https://h.example/p?", "https://h.example/p"),
    ("https://[bad/p?x=1", "[unparseable-url]"),
])
def test_redact_url(url, logged):
    assert inj.redact_url(url) == logged


def test_redact_url_keeps_the_marker_when_it_truncates():
    out = inj.redact_url("https://h.example/" + "p" * 2000 + "?token=SECRET123", limit=40)
    assert out == ("https://h.example/" + "p" * 2000)[:40] + "?[redacted]"
