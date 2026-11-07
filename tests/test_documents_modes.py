"""Mode scope and the HL-2 gate (markitdown spec §7, OD-MID-3 A; REQ-MID-002,
REQ-MID-017). Documents are converted in path mode only, and never when they
would not be scanned."""

import httpx
import pytest

from tests.conftest import DOC_MIME, doc_fixture, document_response

PDF = doc_fixture("minimal.pdf")


def _pdf_route(mock_origin, url="https://trusted.io/deck.pdf"):
    route = mock_origin.get(url)
    route.mock(side_effect=lambda request: document_response(PDF, DOC_MIME["pdf"]))
    return route


def _assert_415(resp):
    assert resp.status_code == 415
    assert resp.text == "Unsupported content type"


def test_header_mode_document_is_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    _pdf_route(mock_origin, "https://other.example/deck.pdf")
    _assert_415(client.get("/", headers={"X-Original-URL": "https://other.example/deck.pdf"}))
    assert worker_spawns == []


def test_header_mode_trusted_host_document_is_415_and_no_worker(app_factory, mock_origin,
                                                                worker_spawns):
    """trusted.io (mode 2, trusted) is unaffected by construction."""
    _main, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    _pdf_route(mock_origin)
    resp = client.get("/", headers={"X-Original-URL": "https://trusted.io/deck.pdf"})
    _assert_415(resp)
    assert worker_spawns == []


def test_sidecar_mode_document_is_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory(ORIGIN_BACKEND="http://backend.example:8080")
    _pdf_route(mock_origin, "http://backend.example:8080/deck.pdf")
    _assert_415(client.get("/deck.pdf"))
    assert worker_spawns == []


def test_forwarded_mode_document_is_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    _pdf_route(mock_origin, "https://fwd.example/deck.pdf")
    _assert_415(client.get("/deck.pdf", headers={"X-Forwarded-Host": "fwd.example"}))
    assert worker_spawns == []


def test_detection_off_document_is_415_and_no_worker(app_factory, mock_origin, worker_spawns):
    main, client = app_factory(INJECTION_DETECTION="off")
    assert main.DOCUMENTS_ENABLED is False
    _pdf_route(mock_origin, "https://example.org/r.pdf")
    _assert_415(client.get("/https://example.org/r.pdf"))
    assert worker_spawns == []


def test_doc_conversion_off_document_is_415(app_factory, mock_origin, worker_spawns):
    main, client = app_factory(DOC_CONVERSION="off")
    assert main.DOCUMENTS_ENABLED is False
    _pdf_route(mock_origin, "https://example.org/r.pdf")
    _assert_415(client.get("/https://example.org/r.pdf"))
    assert worker_spawns == []
    assert client.get("/stats").json()["doc_conversion"] == "off"


def test_detection_off_document_body_is_never_read(app_factory, mock_origin):
    """With documents disabled the read gate is today's: the body is not read."""
    _main, client = app_factory(INJECTION_DETECTION="off")
    pulled = []

    async def _body():
        pulled.append(True)
        yield PDF

    mock_origin.get("https://example.org/r.pdf").mock(return_value=httpx.Response(
        200, content=_body(), headers={"content-type": "application/pdf"}))
    _assert_415(client.get("/https://example.org/r.pdf"))
    assert pulled == []


def test_step0_guard_refuses_unscanned_documents(app_factory, mock_origin):
    """HL-2 defence in depth: even if doc_ok were computed wrongly, the
    branch refuses a document when scan_enabled is False."""
    import asyncio

    from starlette.requests import Request

    main, _client = app_factory()
    request = Request({"type": "http", "method": "GET", "headers": [], "path": "/x",
                       "query_string": b""})
    resp = asyncio.run(main._convert_document(
        kind="pdf", body=PDF, request=request, origin_url="https://e.org/x.pdf",
        mode="path", trusted=False, scan_enabled=False, req_start=0.0))
    assert resp.status_code == 415
    assert resp.body == b"Unsupported content type"


def test_path_mode_accept_header_unchanged(app_factory, mock_origin):
    _main, client = app_factory()
    route = _pdf_route(mock_origin, "https://example.org/r.pdf")
    assert client.get("/https://example.org/r.pdf").status_code == 200
    assert route.calls.last.request.headers["accept"] == \
        "text/markdown, text/html;q=0.9, */*;q=0.8"


@pytest.mark.parametrize("trusted", ["", "trusted.io"])
def test_header_mode_accept_header_unchanged(app_factory, mock_origin, trusted):
    _main, client = app_factory(INJECTION_TRUSTED_HOSTS=trusted)
    route = _pdf_route(mock_origin)
    client.get("/", headers={"X-Original-URL": "https://trusted.io/deck.pdf"})
    assert route.calls.last.request.headers["accept"] == "text/html"


def test_detection_on_generic_415_uses_image_png(app_factory, mock_origin):
    """The generic 415 (non-document type) is unchanged with documents on."""
    _main, client = app_factory()
    mock_origin.get("https://example.com/binary").mock(return_value=httpx.Response(
        200, text="PNG", headers={"content-type": "image/png"}))
    _assert_415(client.get("/https://example.com/binary"))
