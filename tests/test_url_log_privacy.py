"""Caller URLs stay out of the per-fetch log lines (2026-11-13 Low-findings
triage, row 13).

Every fetch wrote the full caller URL to the log twice: the ``Fetching`` line
on the ``mfa`` logger, and httpx's own ``HTTP Request: GET <url>`` line, which
the root logger's INFO level let through. A URL with a credential in its query
string (a signed document link, for example) therefore reached journald on
every request, including on the document path whose ``doc`` line is
content-free. The ``Fetching`` line now carries the host and the URL
fingerprint, and the ``httpx`` logger is held at WARNING.
"""

import logging
import secrets

from app import injection as inj
from tests.conftest import doc_fixture, document_response, html_response

CLEAN_PAGE = "<html><body><article><p>" + "Plain prose. " * 40 + "</p></article></body></html>"


def _signed_url(leaf: str) -> tuple[str, str]:
    token = secrets.token_hex(16)
    return f"https://example.org/PATHMARKER/{leaf}?sig={token}", token


def _assert_url_absent(caplog, url: str, token: str) -> None:
    messages = [f"{r.name}: {r.getMessage()}" for r in caplog.records]
    for message in messages:
        assert token not in message, message
        assert "PATHMARKER" not in message, message
    fetching = [r.getMessage() for r in caplog.records
                if r.name == "mfa" and r.getMessage().startswith("Fetching ")]
    assert len(fetching) == 1, messages
    assert "host=example.org" in fetching[0]
    assert f"urlhash={inj.url_fingerprint(url)}" in fetching[0]


def test_html_fetch_logs_host_and_fingerprint_not_the_url(app_factory, mock_origin, caplog):
    _main, client = app_factory()
    url, token = _signed_url("page")
    mock_origin.get(url).mock(return_value=html_response(CLEAN_PAGE))
    with caplog.at_level(logging.INFO):
        assert client.get(f"/{url}").status_code == 200
    _assert_url_absent(caplog, url, token)


def test_document_fetch_logs_host_and_fingerprint_not_the_url(app_factory, mock_origin,
                                                              caplog):
    _main, client = app_factory()
    url, token = _signed_url("report.pdf")
    mock_origin.get(url).mock(side_effect=lambda request: document_response(
        doc_fixture("minimal.pdf"), "application/pdf"))
    with caplog.at_level(logging.INFO):
        assert client.get(f"/{url}").status_code == 200
    _assert_url_absent(caplog, url, token)
    assert any(r.getMessage().startswith("doc kind=pdf outcome=ok ")
               for r in caplog.records)


def test_httpx_request_lines_are_not_emitted_at_info(app_factory):
    app_factory()
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
