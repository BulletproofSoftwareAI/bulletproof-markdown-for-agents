"""Adversarial review round 3 — debate-confirmed findings G-B1 G-B2 G-A1 G-A4 G-A5 G-A7.

Each test reproduces the finding against the pre-fix code and pins the fix.
"""

import logging
import sys
from types import SimpleNamespace

import pytest

from app import injection as inj
from app.injection import DEFANGED_URL, SIGNALS, defang, signals_header

from tests.conftest import build_app

yaml = pytest.importorskip("yaml")

HOST = "example.com"

# --- G-B1: frontmatter values are YAML double-quoted scalars ---------------

TITLES = [
    "Site: Subtitle",
    "{x: 1}",
    "[a, b]",
    "Foo #bar",
    'He said "hi" \\ ok',
    "",
    "true",
    "123",
    "- item",
    "&anchor *alias !tag",
    "tab\there",
    "nul\x00bell\x07del\x7f c1\x85\x9b",
]


def _html(title: str, desc: str = "A: b #c") -> str:
    return (f"<html><head><title>{title}</title>"
            f'<meta name="description" content="{desc}"></head></html>')


def _load(block: str) -> dict:
    assert block.startswith("---\n") and block.endswith("\n---\n\n")
    data = yaml.safe_load(block[4:-6])
    assert isinstance(data, dict)
    return data


@pytest.mark.parametrize("title", TITLES)
def test_gb1_scanned_frontmatter_round_trips(monkeypatch, title):
    with build_app(monkeypatch) as (main, _client):
        data = _load(main.build_frontmatter(_html(title), None))
        assert data["title"] == inj.sanitize_yaml_value(
            title, main._FRONTMATTER_VALUE_LIMIT)
        assert data["description"] == "A: b #c"
        assert data["frontmatter_source"] == "page-claimed"


@pytest.mark.parametrize("title", TITLES)
def test_gb1_legacy_frontmatter_round_trips(monkeypatch, title):
    with build_app(monkeypatch, INJECTION_DETECTION="off") as (main, _client):
        data = _load(main.extract_frontmatter(_html(title)))
        assert data["title"] == inj.sanitize_yaml_value(title, None)
        assert data["description"] == "A: b #c"


def test_gb1_annotate_keys_keep_types_and_order(monkeypatch):
    verdict = SimpleNamespace(band="annotate", score=42,
                              signals=["exfil_url", "data_uri"])
    with build_app(monkeypatch) as (main, _client):
        block = main.build_frontmatter(_html("Site: Subtitle"), verdict)
        data = _load(block)
    # OD-14: band-only headers — score and signal names left the frontmatter.
    assert list(data) == ["untrusted", "frontmatter_source", "title", "description"]
    assert data["untrusted"] is True
    assert "injection_score" not in data  # OD-14: band-only headers
    assert "injection_signals" not in data  # OD-14: band-only headers
    assert block.startswith("---\nuntrusted: true\nfrontmatter_source: ")


def test_gb1_empty_signals_is_empty_string_not_null(monkeypatch):
    verdict = SimpleNamespace(band="annotate", score=30, signals=[])
    with build_app(monkeypatch) as (main, _client):
        data = _load(main.build_frontmatter(None, verdict))
    assert data == {"untrusted": True}  # OD-14: band-only headers


# --- G-B2: the mfa-injection handler writes to stdout -----------------------

def test_gb2_injection_handler_is_stdout(monkeypatch):
    with build_app(monkeypatch) as (main, _client):
        handler = main._inj_handler
        assert isinstance(handler, logging.StreamHandler)
        assert handler.stream is sys.stdout


# --- OD-16: block lines reach journald at err (stderr), the rest at info ---

def test_od16_error_lines_route_to_stderr_only(monkeypatch):
    import io
    with build_app(monkeypatch) as (main, _client):
        out, err = io.StringIO(), io.StringIO()
        monkeypatch.setattr(main._inj_handler, "stream", out)
        monkeypatch.setattr(main._inj_err_handler, "stream", err)
        main.injection_log.error("verdict=block score=80")
        main.injection_log.warning("verdict=annotate score=40")
        main.injection_log.info("verdict=clean score=12")
    assert err.getvalue().splitlines() == [
        f"mfa-injection[{__import__('os').getpid()}]: verdict=block score=80"]
    assert [l.split(": ", 1)[1] for l in out.getvalue().splitlines()] == [
        "verdict=annotate score=40", "verdict=clean score=12"]


# --- G-A1: CRLF / bare-CR blank lines reset the bracket scanner -------------

@pytest.mark.parametrize("sep", ["\n\n", "\r\n\r\n", "\r\r", "\r\n \t\r\n"])
def test_ga1_blank_line_resets_pending_image(sep):
    text = f"a ![x{sep}[link](https://other.com/p)"
    out, changed, _exfil, _data = defang(text, HOST)
    assert changed == 0
    assert out == text


@pytest.mark.parametrize("sep", ["\r\n", "\r"])
def test_ga1_single_line_ending_does_not_reset(sep):
    # One line ending is not a paragraph break: the open "![" still taints.
    text = f"a ![x{sep}[link](https://other.com/p)"
    out, changed, _exfil, _data = defang(text, HOST)
    assert changed == 1
    assert DEFANGED_URL in out


@pytest.mark.parametrize("sep", ["\r\n\r\n", "\r\r"])
def test_ga1_remote_image_after_crlf_blank_line_still_defanged(sep):
    text = f"intro{sep}![i](https://evil.com/x.png)"
    out, changed, _exfil, _data = defang(text, HOST)
    assert changed == 1
    assert "evil.com" not in out
    assert DEFANGED_URL in out


# --- G-A4: DEFANGED_URL is already safe; defang is idempotent ---------------

IDEMPOTENCE_INPUTS = [
    "![i](https://evil.com/x.png?d=secret)",
    "[l](javascript:alert(1)) and ![j](https://evil.com/a.png \"t\")",
    "<https://evil.com/?q=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa>",
    "[r]: https://evil.com/pixel.png\n\n![x][r]",
    "![bad](https://evil.com/a b c)",
    "plain https://evil.com/path?token=abcdefabcdefabcdefabcdef text",
    "![ok](/local.png) [same](https://example.com/p?q=1)",
]


@pytest.mark.parametrize("text", IDEMPOTENCE_INPUTS)
def test_ga4_second_pass_is_noop(text):
    once, first_changed, _e, _d = defang(text, HOST)
    twice, second_changed, _e2, _d2 = defang(once, HOST)
    assert twice == once
    assert second_changed == 0
    assert first_changed >= 0


@pytest.mark.parametrize("text", [
    f"![x]({DEFANGED_URL})",
    f"[x]({DEFANGED_URL})",
    f'[x]({DEFANGED_URL} "title kept")',
    f"[r]: {DEFANGED_URL}\n\n![y][r]",
])
def test_ga4_existing_defanged_url_untouched(text):
    out, changed, _e, _d = defang(text, HOST)
    assert changed == 0
    assert out == text


# --- G-A5: empty destination and one-line-ending titles ---------------------

@pytest.mark.parametrize("text", ["![t]()", "![t](<>)", "![t]( )"])
def test_ga5_empty_image_destination_left_alone(text):
    out, changed, _e, _d = defang(text, HOST)
    assert changed == 0
    assert out == text


@pytest.mark.parametrize("nl", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize("quote", ['"{}"', "'{}'", "({})"])
def test_ga5_same_origin_image_multiline_title_kept(nl, quote):
    text = "![t](/x.png " + quote.format(f"multi{nl}line") + ")"
    out, changed, _e, _d = defang(text, HOST)
    assert changed == 0
    assert out == text


@pytest.mark.parametrize("nl", ["\n", "\r\n", "\r"])
def test_ga5_cross_origin_image_multiline_title_defanged(nl):
    text = f'![t](https://evil.com/x.png "multi{nl}line")'
    out, changed, _e, _d = defang(text, HOST)
    assert changed >= 1
    assert "evil.com" not in out


def test_ga5_title_cannot_span_blank_line():
    # A blank line ends the paragraph: this is not a title, so the image
    # destination is unparseable and fails closed.
    text = '![t](/x.png "multi\n\nline")'
    out, changed, _e, _d = defang(text, HOST)
    assert changed >= 1
    assert DEFANGED_URL in out


# --- G-A7: every signal fits in the header ----------------------------------

def test_ga7_all_signals_fit_in_header():
    names = sorted(SIGNALS)
    assert len(names) == 23
    assert signals_header(list(names)) == ",".join(names)
    assert inj.MAX_SIGNALS_IN_HEADER >= len(SIGNALS)
