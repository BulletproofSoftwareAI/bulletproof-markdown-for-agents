"""QA LOW finding: origin timeout -> 504, unreachable -> 502, and the /md
query handler (PRD 7 compatibility) were untested."""

import httpx
import pytest

from tests.conftest import CLEAN_PAGE, HIDDEN_TEXT_INJECTION, html_response

URL = "https://a.tld/x"


# ------------------------------------------------------- origin failures


@pytest.mark.parametrize("exc,status,body", [
    (httpx.ReadTimeout("slow"), 504, b"Origin timeout"),
    (httpx.ConnectTimeout("slow"), 504, b"Origin timeout"),
    (httpx.ConnectError("refused"), 502, b"Origin unreachable"),
])
def test_path_mode_origin_failures(app_factory, mock_origin, exc, status, body):
    mock_origin.get(URL).mock(side_effect=exc)
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == status
    assert resp.content == body
    assert client.get("/stats").json()["errors"] == 1


@pytest.mark.parametrize("exc,status", [
    (httpx.ReadTimeout("slow"), 504),
    (httpx.ConnectError("refused"), 502),
])
def test_header_mode_origin_failures(app_factory, mock_origin, exc, status):
    mock_origin.get(URL).mock(side_effect=exc)
    _, client = app_factory()
    resp = client.get("/x", headers={"X-Original-URL": URL})
    assert resp.status_code == status


def test_origin_failure_is_not_cached(app_factory, mock_origin):
    route = mock_origin.get(URL)
    route.side_effect = [httpx.ConnectError("refused"), html_response(CLEAN_PAGE)]
    _, client = app_factory()
    assert client.get(f"/{URL}").status_code == 502
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    assert resp.headers["X-Cache"] == "MISS"


# ----------------------------------------------------------------- /md


def test_md_missing_url_is_400(app_factory):
    _, client = app_factory()
    resp = client.get("/md")
    assert resp.status_code == 400
    assert b"Missing ?url=" in resp.content


def test_md_blank_url_is_400(app_factory):
    _, client = app_factory()
    assert client.get("/md", params={"url": "   "}).status_code == 400


@pytest.mark.parametrize("bad", ["example.com/page", "ftp://a.tld/x", "/relative"])
def test_md_non_absolute_url_is_400(app_factory, mock_origin, bad):
    _, client = app_factory()
    resp = client.get("/md", params={"url": bad})
    assert resp.status_code == 400
    assert b"absolute http(s) URL" in resp.content
    assert not mock_origin.calls


def test_md_converts_and_is_scanned_like_path_mode(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory()
    resp = client.get("/md", params={"url": URL})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/markdown")
    assert "Example Domain" in resp.text
    assert resp.headers["X-Injection-Detection"] == "on"


def test_md_blocks_injection(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _, client = app_factory()
    resp = client.get("/md", params={"url": URL})
    assert resp.status_code == 403
    assert resp.content == b""


def test_md_head_returns_no_body(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory()
    resp = client.head("/md", params={"url": URL})
    assert resp.status_code == 200
    assert resp.content == b""


def test_md_origin_timeout_is_504(app_factory, mock_origin):
    mock_origin.get(URL).mock(side_effect=httpx.ReadTimeout("slow"))
    _, client = app_factory()
    assert client.get("/md", params={"url": URL}).status_code == 504
