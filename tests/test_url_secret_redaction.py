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
from urllib.parse import urlencode, urlsplit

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
    if how == "forwarded":
        parts = urlsplit(url)
        return client.get(f"{parts.path}?{parts.query}",
                          headers={"X-Forwarded-Host": parts.netloc})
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


@pytest.mark.parametrize("how", ["md", "path", "header", "forwarded"])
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
    for how in ("md", "path", "header"):
        assert _request(client, how, url).status_code == 400, how
    assert not route.called


def test_a_fullwidth_at_sign_is_refused_and_never_logged(
        app_factory, mock_origin, caplog, inj_caplog):
    """U+FF20 is not "@", but urlparse refuses a netloc that NFKC-normalises
    to one, and its error quotes the netloc."""
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = client.get("/md", params={"url": f"https://user:secret\uff20{HOST}/p"})
    assert 400 <= resp.status_code < 500
    assert not route.called
    _assert_no_secret(_all_log_text(caplog, inj_caplog), "log records")


@pytest.mark.parametrize("raw", [
    f"/https://user:ab%2Fcdef@{HOST}/p",
    f"/https://user:ab%2fcdef%40{HOST}/p",
    f"/https://user:12%2Fcdef@{HOST}/p",
    f"/https://user:12%3Fcdef@{HOST}/p",
    f"/https://user:12%23cdef@{HOST}/p",
    f"/https://{HOST}:443%2Fcdef@{HOST}/p",
])
def test_a_password_holding_an_encoded_delimiter_is_refused_in_path_mode(
        app_factory, mock_origin, caplog, inj_caplog, raw):
    """The server decodes the path, so the authority would end at the decoded
    "/", "?" or "#" (with a numeric password prefix it is even a valid port):
    refused as credentials from the raw path, never fetched or logged."""
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = client.get(raw)
    assert resp.status_code == 400
    assert "credentials" in resp.text
    assert not route.called
    text = _all_log_text(caplog, inj_caplog)
    assert "URL carries credentials" in text, text
    assert "cdef" not in text and "user:ab" not in text and "user:12" not in text, text


@pytest.mark.parametrize("raw", [
    f"/https://{HOST}/@team/p",
    f"/https://{HOST}/a%2Fb/p",
    f"/https://{HOST}/a%40b/p",
    f"/https://{HOST}/%E2%82%AC/p",
])
def test_legitimate_path_mode_urls_are_not_refused(app_factory, mock_origin, raw):
    mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    assert client.get(raw).status_code == 200


def test_a_token_parsed_as_a_scheme_is_not_logged(app_factory, mock_origin, caplog, inj_caplog):
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = client.get("/", headers={"X-Original-URL": "tokenSECRET123:pw@pages.example.org/p"})
    assert 400 <= resp.status_code < 500
    text = _all_log_text(caplog, inj_caplog)
    assert "Blocked%20scheme%3A%20%5Bother%5D" in text, text
    assert "SECRET123" not in text


def test_an_at_sign_in_the_path_or_query_is_not_userinfo(app_factory, mock_origin):
    url = f"https://{HOST}/@team/p?mail=a@b.example"
    mock_origin.get(url).mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    assert client.get("/md", params={"url": url}).status_code == 200
    assert client.get(f"/{url}").status_code == 200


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


@pytest.mark.parametrize("how", ["md", "path", "header", "forwarded"])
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
    text = _all_log_text(caplog, inj_caplog)
    assert f"Fetching host={HOST} urlhash=" in text  # the capture is live
    _assert_no_secret(text, "log records")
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
        f'  - navigating to "{USERINFO_URL}", waiting until "networkidle"\n'
        f"  - repr {USERINFO_URL!r} and a quote in the query "
        f"https://{HOST}/p?a=it's&token=SECRET123")
    text = main._log_exc(exc)
    _assert_no_secret(text, "_log_exc")
    assert inj.sanitize_log_value(LOGGED) in text


def test_exception_quoting_the_url_verbatim_is_redacted_with_the_url_given(app_factory):
    """A library may quote the URL exactly as given, quotes and spaces
    included, which ends any URL scan early; the URL's own query and
    userinfo are cut out first."""
    main, _client = app_factory()
    url = f'https://user:secret@{HOST}/p?x="a b"&token=SECRET123'
    text = main._log_exc(RuntimeError(f'navigating to "{url}" failed'), url=url)
    _assert_no_secret(text, "_log_exc")
    padded = main._log_exc(RuntimeError("x" * 4080 + f' "{url}"'), url=url)
    _assert_no_secret(padded, "_log_exc across the 4096 cut")


def test_forwarded_host_must_be_a_host_and_port(app_factory, mock_origin):
    route = mock_origin.route().mock(return_value=html_response(CLEAN_PAGE))
    _main, client = app_factory()
    for bad in (f"{HOST}?item=", f"{HOST}/x", f"{HOST}#f", f"{HOST}\\x"):
        resp = client.get("/SECRET123", headers={"X-Forwarded-Host": bad})
        assert resp.status_code == 403, bad
    assert not route.called
    mock_origin.get(f"https://{HOST}:8443/p").mock(return_value=html_response(CLEAN_PAGE))
    assert client.get("/p", headers={"X-Forwarded-Host": f"{HOST}:8443"}).status_code == 200


def test_origin_content_type_quoting_the_url_is_redacted(
        app_factory, mock_origin, caplog, inj_caplog):
    mock_origin.get(QUERY_URL).mock(return_value=httpx.Response(
        200, headers={"content-type": f"application/x-thing; src={QUERY_URL}"},
        content=b"x"))
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        assert client.get("/md", params={"url": QUERY_URL}).status_code == 415
    text = _all_log_text(caplog, inj_caplog)
    assert "Rejected non-HTML content-type" in text
    assert "x-thing" not in text  # the origin's value is not logged at all
    _assert_no_secret(text, "log records")


def test_url_glued_to_a_long_word_is_still_redacted():
    assert "SECRET123" not in inj.redact_urls_in_text(
        "x" * 40 + "https://user:secret@h.example/?t=SECRET123")


def test_url_scan_is_linear_on_a_long_run_of_letters():
    import time
    start = time.perf_counter()
    inj.redact_urls_in_text("a" * 200_000 + "://x/?t=SECRET123")
    assert time.perf_counter() - start < 1.0


# ------------------------------------------------------------ access log


@pytest.mark.parametrize("path, query, logged", [
    ("/md", urlencode({"url": USERINFO_URL}).encode(), "/md?[redacted]"),
    ("/md", urlencode({"url": QUERY_URL}).encode(), "/md?[redacted]"),
    # Any "@" in the target: no part of the target (it may end a password).
    (f"/https://user:secret@{HOST}/p", b"token=SECRET123", "/[redacted]?[redacted]"),
    (f"/https://{HOST}/p", b"token=SECRET123", "/" + LOGGED),
    (f"/https://{HOST}/p?token=SECRET123", b"", "/" + LOGGED),  # %3F in the raw path
    (f"/prefix/https://{HOST}/p", b"token=SECRET123", "/prefix/" + LOGGED),
    (f"/prefix/https://user:secret@{HOST}/p", b"token=SECRET123",
     "/[redacted]?[redacted]"),
    (f"/HTTPS://{HOST}/p", b"token=SECRET123", f"/https://{HOST}/p?[redacted]"),
    (f"/HTTPS://user:secret@{HOST}/p", b"token=SECRET123", "/[redacted]?[redacted]"),
    # Forwarded and sidecar modes: a decoded "?" in the path starts the query.
    ("/p?token=SECRET123", b"", "/p?[redacted]"),
    ("/p?next=https://example.org/SECRET123", b"", "/p?[redacted]"),
    (f"/https://user:secret/p", b"token=SECRET123", "/https://user/p?[redacted]"),
    # Not fetchable (is_url is false), but the caller's credentials still stay out.
    ("/https:/user:secret@h.example/p", b"", "/[redacted]"),
    ("/https%3A//user:secret@h.example/p", b"", "/[redacted]"),
    ("/https%3A//user:ab/cdef@h.example/p", b"", "/[redacted]"),
    # No recognisable scheme: nothing of the target.
    ("/x/user:ab/cdef@h.example/p", b"t=SECRET123", "/[redacted]?[redacted]"),
    ("/@x/https://user:ab@h.example/p", b"", "/[redacted]"),
    # The separator still encoded, ":" and a decoded "/" in the password.
    ("/https%3A//x/b:/cdef@h.example/p", b"", "/[redacted]"),
    # A still-encoded "@".
    ("/https%3A//user:pw%40h.example/p", b"", "/[redacted]"),
    # A %2F in the password, already decoded by uvicorn: "@" in the path.
    ("/https://user:ab/cdef@h.example/p", b"t=SECRET123", "/[redacted]?[redacted]"),
    ("/https://user:ab/cd?ef@h.example/p", b"", "/[redacted]?[redacted]"),
    ("/https://user:ab/cd#ef@h.example/p", b"", "/[redacted]"),
    ("/https://h.example/@team/p", b"", "/[redacted]"),
    # A scheme-like run inside the password; an encoded scheme separator.
    ("/https://user:ab/x:/cdef@h.example/p", b"", "/[redacted]"),
    # Single slash (a slash-merging proxy) and any scheme.
    ("/https:/user:ab/cdef@h.example/p", b"", "/[redacted]"),
    ("/ftp://user:ab/cdef@h.example/p", b"", "/[redacted]"),
    ("http://c/https://h.example/p", b"", "http://c/https://h.example/p"),
    ("http://c/https://u@x:secret@h.example/p", b"", "/[redacted]"),
    ("http://c/https://user:" + "s" * 600 + "secret@h.example/p", b"", "/[redacted]"),
    ("/health", b"", "/health"),
    ("/stats", b"x=SECRET123", "/stats?[redacted]"),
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


def test_absolute_form_target_in_the_access_line_is_redacted(app_factory, caplog):
    """h11 accepts "GET http://converter/https://user:secret@.../p?..." too."""
    app_factory()
    target = (f"http%3A//converter:8090/https%3A//user%3Asecret%40{HOST}/p"
              "?token=SECRET123")
    with caplog.at_level(logging.INFO, logger="uvicorn.access"):
        logging.getLogger("uvicorn.access").info(
            '%s - "%s %s HTTP/%s" %d', "203.0.113.9:5000", "GET", target, "1.1", 400)
    [record] = [r for r in caplog.records if r.name == "uvicorn.access"]
    assert record.getMessage() == (
        '203.0.113.9:5000 - "GET /[redacted]?[redacted] HTTP/1.1" 400')


def test_access_line_through_uvicorns_formatter_and_the_module_handler(app_factory, capsys):
    """Logger filter, then the handler _split_streams builds, then uvicorn's
    own AccessFormatter, which unpacks the five arguments."""
    from uvicorn.logging import AccessFormatter

    main, _client = app_factory()
    access = logging.getLogger("uvicorn.access")
    saved = (list(access.handlers), access.propagate, access.level)
    access.propagate = False
    access.setLevel(logging.INFO)
    main._split_streams(access, AccessFormatter(
        '%(client_addr)s - "%(request_line)s" %(status_code)s', use_colors=False))
    try:
        scope = {"path": f"/https://user:secret@{HOST}/p", "query_string": b"token=SECRET123"}
        access.info('%s - "%s %s HTTP/%s" %d', "203.0.113.9:5000", "GET",
                    get_path_with_query_string(scope), "1.1", 400)
    finally:
        for handler in list(access.handlers):
            access.removeHandler(handler)
        for handler in saved[0]:
            access.addHandler(handler)
        access.propagate, access.level = saved[1], saved[2]
    out, _err = capsys.readouterr()
    assert '203.0.113.9:5000 - "GET /[redacted]?[redacted] HTTP/1.1" 400' in out
    _assert_no_secret(out, "access line")


def test_asgi_trace_scope_is_reduced_to_a_redacted_path(app_factory, caplog):
    app_factory()
    scope = {"type": "http", "method": "GET", "path": "/md",
             "query_string": urlencode({"url": USERINFO_URL}).encode(),
             "headers": [(b"x-original-url", USERINFO_URL.encode())]}
    with caplog.at_level(5, logger="uvicorn.asgi"):
        logging.getLogger("uvicorn.asgi").log(5, "%s [%d] Started scope=%s", "ASGI", 1, scope)
    [record] = [r for r in caplog.records if r.name == "uvicorn.asgi"]
    assert record.getMessage() == "ASGI [1] Started scope={type: http, method: GET, path: /md?[redacted]}"


def test_uvicorn_websocket_handshake_line_is_redacted(app_factory, caplog):
    """uvicorn logs a refused WebSocket handshake on uvicorn.error."""
    app_factory()
    scope = {"path": "/md", "query_string": urlencode({"url": USERINFO_URL}).encode()}
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        logging.getLogger("uvicorn.error").info(
            '%s - "WebSocket %s" 403', "203.0.113.9:5000", get_path_with_query_string(scope))
    [record] = [r for r in caplog.records if r.name == "uvicorn.error"]
    assert record.getMessage() == '203.0.113.9:5000 - "WebSocket /md?[redacted]" 403'


def test_request_target_filter_is_installed_once_across_reloads():
    import app.main as main
    main = importlib.reload(importlib.reload(main))
    for name in ("uvicorn.access", "uvicorn.error", "uvicorn.asgi"):
        filters = [f for f in logging.getLogger(name).filters
                   if type(f).__name__ == "_RedactRequestTargets"]
        assert len(filters) == 1 and isinstance(filters[0], main._RedactRequestTargets)


def test_module_handler_writes_the_redacted_line_to_its_stream(app_factory, capsys):
    """End to end through a handler the module builds (_split_streams)."""
    main, _client = app_factory()
    logger = logging.getLogger("test-m4a-redaction")
    logger.propagate = False
    main._split_streams(logger, logging.Formatter("%(message)s"))
    try:
        logger.warning("fetch of %s failed", USERINFO_URL)
        try:
            raise ValueError(f"boom {QUERY_URL}")
        except ValueError:
            logger.error("unexpected", exc_info=True)
    finally:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
    out, err = capsys.readouterr()
    assert f"fetch of {LOGGED} failed" in out
    assert "unexpected" in err and f"boom {LOGGED}" in err
    assert "SECRET123" not in out + err and "user:secret" not in out + err


def test_an_access_record_that_cannot_be_redacted_keeps_its_shape(app_factory):
    from uvicorn.logging import AccessFormatter

    main, _client = app_factory()
    record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1,
                               '%s - "%s %s HTTP/%s" %d', ("a", "GET", "/x"), None)
    main._withhold(record)
    line = AccessFormatter('%(request_line)s', use_colors=False).format(record)
    assert "[withheld: URL redaction failed]" in line


def test_the_access_filter_withholds_a_target_it_cannot_redact(app_factory, monkeypatch):
    from uvicorn.logging import AccessFormatter

    main, _client = app_factory()

    def broken(_target):
        raise RuntimeError("redaction failed")

    monkeypatch.setattr(main, "_redact_request_target", broken)
    record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1,
                               '%s - "%s %s HTTP/%s" %d',
                               ("a", "GET", f"/{USERINFO_URL}", "1.1", 200), None)
    assert main._RedactRequestTargets().filter(record)
    line = AccessFormatter('%(request_line)s', use_colors=False).format(record)
    assert "[withheld: URL redaction failed]" in line
    _assert_no_secret(line, "withheld access line")


def test_a_bad_forwarded_proto_is_not_echoed(app_factory, caplog, inj_caplog):
    _main, client = app_factory()
    with caplog.at_level(logging.DEBUG):
        resp = client.get("/p", headers={"X-Forwarded-Proto": "tokenSECRET123",
                                         "X-Forwarded-Host": HOST})
    assert 400 <= resp.status_code < 500
    text = _all_log_text(caplog, inj_caplog)
    assert "X-Forwarded-Proto" in text, text
    assert "SECRET123" not in text


def test_a_record_that_cannot_be_redacted_is_withheld(app_factory):
    main, _client = app_factory()
    record = logging.LogRecord("mfa", logging.INFO, __file__, 1,
                               "%s %s", (QUERY_URL,), None)  # too few args
    assert main._RedactUrlsInRecord().filter(record)
    assert record.getMessage() == "log record withheld: URL redaction failed"


# ------------------------------------------------- last line of defence


def test_module_handlers_redact_any_url_in_message_and_traceback(app_factory):
    main, _client = app_factory()
    checked = 0
    for handler in (main._inj_handler, main._inj_err_handler,
                    *logging.getLogger().handlers):
        if handler.__class__ is logging.StreamHandler:
            # By name: handlers left by earlier reloads carry an older class object.
            assert any(type(f).__name__ == "_RedactUrlsInRecord" for f in handler.filters)
            checked += 1
    assert checked >= 4  # two mfa-injection handlers, two root handlers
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
    ("//h.example/p?x=1", "//h.example/p?[redacted]"),
])
def test_redact_url(url, logged):
    assert inj.redact_url(url) == logged


def test_redact_url_keeps_the_marker_when_it_truncates():
    out = inj.redact_url("https://h.example/" + "p" * 2000 + "?token=SECRET123", limit=40)
    assert out == ("https://h.example/" + "p" * 2000)[:40] + "?[redacted]"
