"""/stats, /health and the per-outcome counters (markitdown spec §8.2-8.3;
REQ-MID-016)."""

import asyncio

import pytest
from starlette.requests import Request

from app import documents
from tests.conftest import DOC_MIME, doc_fixture, document_response

COUNTERS = {
    "doc_converted", "doc_rejected_type", "doc_too_large", "doc_zip_rejected",
    "doc_timeouts", "doc_busy", "doc_failed", "doc_empty",
}


def test_stats_keys_present_and_zero_at_start(app_factory):
    _main, client = app_factory()
    stats = client.get("/stats").json()
    for key in COUNTERS:
        assert stats[key] == 0, key
    assert stats["doc_kind_counts"] == {"pdf": 0, "docx": 0, "pptx": 0, "xlsx": 0}
    assert stats["doc_conversion"] == "on"


def test_counter_table_covers_every_outcome():
    assert set(documents.OUTCOME_COUNTERS) == set(documents.DocOutcome)
    assert set(documents.STAT_KEYS) == COUNTERS
    assert set(documents.ERROR_RESPONSES) == set(documents.DocOutcome) - {documents.DocOutcome.OK}


@pytest.mark.parametrize("outcome", [o for o in documents.DocOutcome
                                     if o is not documents.DocOutcome.OK])
def test_each_outcome_increments_its_counter(app_factory, outcome):
    """Every failure outcome: exactly its counter(s), errors+1, its constant
    body and status."""
    main, client = app_factory()
    before = client.get("/stats").json()
    resp = main._doc_error(outcome, kind="pdf", origin_url="https://e.org/x",
                           req_start=0.0)
    after = client.get("/stats").json()
    status, body = documents.ERROR_RESPONSES[outcome]
    assert resp.status_code == status and resp.body == body.encode()
    expected = set(documents.OUTCOME_COUNTERS[outcome])
    for key in COUNTERS:
        assert after[key] - before[key] == (1 if key in expected else 0), (outcome, key)
    assert after["errors"] - before["errors"] == 1
    if outcome is documents.DocOutcome.BUSY:
        assert resp.headers["retry-after"] == "5"


def test_ok_outcome_counts_converted_and_kind(app_factory, mock_origin):
    _main, client = app_factory()
    mock_origin.get("https://example.org/a").mock(side_effect=lambda r: document_response(
        doc_fixture("minimal.pptx"), DOC_MIME["pptx"]))
    assert client.get("/https://example.org/a").status_code == 200
    stats = client.get("/stats").json()
    assert stats["doc_converted"] == 1
    assert stats["doc_kind_counts"]["pptx"] == 1
    assert stats["errors"] == 0


def test_blocks_not_counted_as_errors(app_factory, mock_origin):
    _main, client = app_factory()
    mock_origin.get("https://example.org/a").mock(side_effect=lambda r: document_response(
        doc_fixture("injection_mixed.docx"), DOC_MIME["docx"]))
    assert client.get("/https://example.org/a").status_code == 403
    stats = client.get("/stats").json()
    assert stats["errors"] == 0
    assert stats["injection_blocked"] == 1
    assert stats["doc_converted"] == 1  # blocks are counted in both


def test_magic_mismatch_counted_through_the_pipeline(app_factory, mock_origin):
    _main, client = app_factory()
    mock_origin.get("https://example.org/a").mock(side_effect=lambda r: document_response(
        b"<html></html>", DOC_MIME["pdf"]))
    assert client.get("/https://example.org/a").status_code == 415
    stats = client.get("/stats").json()
    assert stats["doc_rejected_type"] == 1
    assert stats["doc_kind_counts"]["pdf"] == 1
    assert stats["errors"] == 1


def test_detection_off_outcome_via_step0(app_factory):
    main, client = app_factory()
    request = Request({"type": "http", "method": "GET", "headers": [], "path": "/x",
                       "query_string": b""})
    asyncio.run(main._convert_document(kind="docx", body=b"PK", request=request,
                                       origin_url="https://e.org/x", mode="path",
                                       trusted=False, scan_enabled=False, req_start=0.0))
    assert client.get("/stats").json()["doc_rejected_type"] == 1


def test_read_gate_mismatch_via_convert_document(app_factory, worker_spawns, caplog):
    """Step 1: the branch was entered but the body was never read under the
    document cap (body=None). It must answer 415 read_gate_mismatch through
    the real _convert_document, never spawn a worker, never scan None."""
    import logging

    main, client = app_factory()
    request = Request({"type": "http", "method": "GET", "headers": [], "path": "/x",
                       "query_string": b""})
    with caplog.at_level(logging.INFO, logger="mfa"):
        resp = asyncio.run(main._convert_document(
            kind="pdf", body=None, request=request, origin_url="https://e.org/x.pdf",
            mode="path", trusted=False, scan_enabled=True, req_start=0.0))
    assert resp.status_code == 415
    assert resp.body == b"Unsupported content type"
    assert "doc kind=pdf outcome=read_gate_mismatch bytes=0 " in caplog.text
    assert worker_spawns == []
    stats = client.get("/stats").json()
    assert stats["doc_rejected_type"] == 1
    assert stats["doc_kind_counts"]["pdf"] == 1
    assert stats["errors"] == 1


def test_health_exposes_document_config(app_factory):
    _main, client = app_factory(MAX_DOC_BYTES="12345", DOC_CONVERT_TIMEOUT="7.5",
                                DOC_MAX_OUTPUT_BYTES="99999")
    health = client.get("/health").json()
    assert health["documents"] == "on"
    assert health["doc_max_bytes"] == 12345
    assert health["doc_convert_timeout"] == 7.5
    assert health["doc_max_output_bytes"] == 99999


def test_health_documents_off_when_detection_off(app_factory):
    _main, client = app_factory(INJECTION_DETECTION="off")
    assert client.get("/health").json()["documents"] == "off"
