"""Log-injection hygiene (CodeQL py/log-injection).

The July repo routed every logged URL through ``_lg()`` (CR/LF and
non-printables escaped, truncated). The live service uses
``injection.sanitize_log_value()``, which is stricter: it percent-encodes the
whole value before truncating, so no control character survives. The last two
call sites that still logged a raw exception text (detector and classifier
failures) now go through it as well.
"""

import logging

import pytest

from app import injection as inj
from tests.conftest import html_response

URL = "https://example.org/page"
CLEAN_PAGE = "<html><body><article><p>" + "Plain prose. " * 40 + "</p></article></body></html>"


@pytest.mark.parametrize("value", [
    "https://evil.example/\r\nINFO forged entry",
    "https://evil.example/\x1b[31mred\x00",
    "line1 line2\x85",
])
def test_sanitize_log_value_leaves_no_control_characters(value):
    out = inj.sanitize_log_value(value)
    assert all(ch.isprintable() for ch in out), repr(out)
    assert "\n" not in out and "\r" not in out


def test_sanitize_log_value_truncates_after_encoding():
    out = inj.sanitize_log_value("\n" * 1000, limit=50)
    assert len(out) <= 50
    assert "\n" not in out


def test_detector_exception_text_is_sanitised_in_the_log(app_factory, mock_origin,
                                                         monkeypatch, caplog):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory()

    def _boom(*args, **kwargs):
        raise RuntimeError("bad\r\nINFO forged log entry")

    monkeypatch.setattr(main.inj, "scan_and_defang", _boom)
    with caplog.at_level(logging.ERROR, logger="mfa"):
        resp = client.get(f"/{URL}")
    assert resp.status_code == 403
    assert resp.headers["X-Injection-Blocked"] == "detector_error"
    lines = [r.getMessage() for r in caplog.records if "Detector raised" in r.getMessage()]
    assert lines, "detector failure was not logged"
    for line in lines:
        assert "\n" not in line and "\r" not in line
        assert "forged" in line  # still diagnosable, just encoded
