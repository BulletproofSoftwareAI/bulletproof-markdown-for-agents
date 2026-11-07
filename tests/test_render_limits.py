"""Size, media-type and executor limits on the conversion pipeline.

B-6:  Playwright's page.content() was never checked against MAX_HTML_BYTES.
B-12: native-markdown detection was a substring test on the Content-Type, so
      "text/html; x=text/markdown" took the html=None path and skipped every
      HTML detector.
B-8:  scans and trafilatura shared the default executor; timed-out scans kept
      their threads and starved ordinary conversions.
"""

import inspect
import random
import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from tests.conftest import CLEAN_PAGE, html_response, markdown_response
from tests.test_redirect_trust import THIN_PAGE, _install_fake_browser

URL = "https://a.tld/x"

# Static HTML with a little text: trafilatura returns something, but below
# MIN_CONTENT_TOKENS, so the Playwright fallback is attempted.
SHORT_PAGE = ("<html><head><title>s</title></head><body><article>"
              "<p>Short static stub text here.</p></article></body></html>")


def _huge_rendered(limit: int) -> str:
    pad = "<p>" + "rendered filler text " * 50 + "</p>"
    html = CLEAN_PAGE
    while len(html.encode("utf-8")) <= limit:
        html = html.replace("</article>", pad + "</article>", 1)
    return html


# ------------------------------------------------------------------- B-6


def test_oversize_render_falls_back_to_static_result(app_factory, mock_origin,
                                                     monkeypatch, caplog):
    mock_origin.get(URL).mock(return_value=html_response(SHORT_PAGE))
    main, client = app_factory(MAX_HTML_BYTES="20000")
    rendered = _huge_rendered(20000)
    _install_fake_browser(monkeypatch, main, URL, rendered)
    seen = []
    real = main.convert_html_to_markdown
    monkeypatch.setattr(main, "convert_html_to_markdown",
                        lambda h: seen.append(len(h)) or real(h))
    with caplog.at_level("WARNING", logger="mfa"):
        resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    assert resp.headers["X-Markdown-Source"] == "converted"
    assert "Short static stub" in resp.text
    assert len(rendered) not in seen, "over-cap rendered HTML was converted"
    assert any("over MAX_HTML_BYTES" in r.getMessage() for r in caplog.records)


def test_oversize_render_without_static_result_is_413(app_factory, mock_origin, monkeypatch):
    mock_origin.get(URL).mock(return_value=html_response(THIN_PAGE))
    main, client = app_factory(MAX_HTML_BYTES="20000")
    _install_fake_browser(monkeypatch, main, URL, _huge_rendered(20000))
    resp = client.get(f"/{URL}")
    assert resp.status_code == 413
    assert resp.text == "Page too large for conversion"
    assert len(main._cache) == 0


def test_oversize_render_log_is_sanitised(app_factory, mock_origin, monkeypatch, caplog):
    target = "https://a.tld/x%0aFAKE"
    mock_origin.get(target).mock(return_value=html_response(THIN_PAGE))
    main, client = app_factory(MAX_HTML_BYTES="20000")
    _install_fake_browser(monkeypatch, main, target, _huge_rendered(20000))
    with caplog.at_level("WARNING", logger="mfa"):
        client.get("/", headers={"X-Original-URL": target})
    lines = [r.getMessage() for r in caplog.records if "over MAX_HTML_BYTES" in r.getMessage()]
    assert lines
    for line in lines:
        assert "\n" not in line and "\r" not in line


def test_render_under_cap_is_still_used(app_factory, mock_origin, monkeypatch):
    mock_origin.get(URL).mock(return_value=html_response(THIN_PAGE))
    main, client = app_factory()
    _install_fake_browser(monkeypatch, main, URL, CLEAN_PAGE)
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    assert resp.headers["X-Markdown-Source"] == "rendered"


# ------------------------------------------------------------------- B-12


def _ct_response(body: str, ct: str):
    return httpx.Response(200, text=body, headers={"content-type": ct})


def test_markdown_as_a_parameter_does_not_select_native(app_factory, mock_origin):
    mock_origin.get(URL).mock(
        return_value=_ct_response(CLEAN_PAGE, "text/html; x=text/markdown")
    )
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    assert resp.headers["X-Markdown-Source"] == "converted", "HTML detectors skipped"


@pytest.mark.parametrize("ct", [
    "text/markdown", "text/markdown; charset=utf-8", " Text/Markdown ;charset=utf-8",
])
def test_exact_markdown_media_type_is_native(app_factory, mock_origin, ct):
    mock_origin.get(URL).mock(return_value=_ct_response("# Title\n\nBody text.\n", ct))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    assert resp.headers["X-Markdown-Source"] == "native"


@pytest.mark.parametrize("ct", ["text/markdownx", "application/text/markdown", "text/x-markdown"])
def test_lookalike_media_types_are_not_native(app_factory, mock_origin, ct):
    mock_origin.get(URL).mock(return_value=_ct_response("# Title\n", ct))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 415


def test_native_size_cap_semantics_unchanged(app_factory, mock_origin):
    """The cap is on the UTF-8 re-encoded text: 'é' is one char, two bytes."""
    main, client = app_factory(MAX_HTML_BYTES="1000")
    mock_origin.get(URL).mock(return_value=markdown_response("é" * 501))
    assert client.get(f"/{URL}").status_code == 413
    mock_origin.get(URL).mock(return_value=markdown_response("é" * 499))
    assert client.get(f"/{URL}").status_code == 200


def test_utf8_len_exceeds_matches_full_encode(app_factory):
    main, _ = app_factory()
    rng = random.Random(1234)
    alphabet = ["a", "é", "中", "\U0001f600", "\ud800"]
    for _ in range(2000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        limit = rng.randint(0, 170)
        expected = len(text.encode("utf-8", "replace")) > limit
        assert main._utf8_len_exceeds(text, limit) is expected, (text, limit)


# ------------------------------------------------------------------- B-8


def test_executors_default_to_four_workers_and_are_distinct(app_factory):
    main, _ = app_factory(INJECTION_SCAN_WORKERS=None, CONVERT_WORKERS=None)
    assert isinstance(main._scan_executor, ThreadPoolExecutor)
    assert isinstance(main._convert_executor, ThreadPoolExecutor)
    assert main._scan_executor is not main._convert_executor
    assert main._scan_executor._max_workers == 4
    assert main._convert_executor._max_workers == 4


def test_executor_sizes_come_from_env(app_factory):
    main, _ = app_factory(INJECTION_SCAN_WORKERS="2", CONVERT_WORKERS="3")
    assert main._scan_executor._max_workers == 2
    assert main._convert_executor._max_workers == 3


def test_executors_are_shut_down_with_the_app(monkeypatch):
    from tests.conftest import build_app
    with build_app(monkeypatch) as (main, _client):
        scan, conv = main._scan_executor, main._convert_executor
    assert main._scan_executor is None and main._convert_executor is None
    with pytest.raises(RuntimeError):
        scan.submit(lambda: None)
    with pytest.raises(RuntimeError):
        conv.submit(lambda: None)


def test_scan_and_conversion_run_on_their_own_pools(app_factory, mock_origin, monkeypatch):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory()
    names = {}
    real_scan, real_conv = main.inj.scan_and_defang, main.convert_html_to_markdown

    def _scan(*a, **k):
        names["scan"] = threading.current_thread().name
        return real_scan(*a, **k)

    def _conv(h):
        names["convert"] = threading.current_thread().name
        return real_conv(h)

    monkeypatch.setattr(main.inj, "scan_and_defang", _scan)
    monkeypatch.setattr(main, "convert_html_to_markdown", _conv)
    assert client.get(f"/{URL}").status_code == 200
    assert names["scan"].startswith("mfa-scan")
    assert names["convert"].startswith("mfa-convert")


def test_orphaned_scans_do_not_starve_conversion(app_factory, mock_origin, monkeypatch):
    """Every scan worker stuck on a timed-out scan; a request that needs only
    conversion (trusted host, no scan) must still be served."""
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    mock_origin.get("https://trusted.io/p").mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory(INJECTION_SCAN_WORKERS="1", INJECTION_SCAN_TIMEOUT="0.2",
                               INJECTION_TRUSTED_HOSTS="trusted.io")
    release = threading.Event()
    monkeypatch.setattr(main.inj, "scan_and_defang", lambda *a, **k: release.wait(10))
    try:
        blocked = client.get(f"/{URL}")
        assert blocked.status_code == 403
        assert blocked.headers["X-Injection-Blocked"] == "scan_timeout"
        ok = client.get("/", headers={"X-Original-URL": "https://trusted.io/p"})
        assert ok.status_code == 200
        assert ok.headers["X-Injection-Detection"] == "bypassed"
    finally:
        release.set()


def test_no_deprecated_get_event_loop(app_factory):
    main, _ = app_factory()
    assert "get_event_loop()" not in inspect.getsource(main)
