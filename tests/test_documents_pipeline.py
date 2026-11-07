"""End-to-end document conversion and the response contract (markitdown spec
§2, §6, §10.2; REQ-MID-012, 013, 014)."""

import re

import pytest

from tests.conftest import DOC_MIME, doc_fixture, document_response

URL = "https://example.org/files/doc"
ENVELOPE_OPEN = re.compile(r'^<untrusted-web-content id="([0-9a-f]{16})">\n')


def _get(app_factory, mock_origin, name, *, method="GET", ct=None, path=None, **env):
    kind = name.rsplit(".", 1)[1]
    main, client = app_factory(**env)
    mock_origin.get(URL).mock(side_effect=lambda request: document_response(
        doc_fixture(name), ct or DOC_MIME[kind]))
    resp = client.request(method, path or f"/{URL}")
    return main, client, resp


def _assert_contract(resp):
    assert resp.status_code == 200, resp.text
    assert resp.headers["x-markdown-source"] == "document"
    assert int(resp.headers["x-markdown-tokens"]) >= 0
    assert resp.headers["content-signal"]
    assert resp.headers["vary"] == "accept"
    assert resp.headers["x-converted-by"] == "markdown-for-agents/1.0"
    assert resp.headers["x-injection-detection"] == "on"
    assert resp.headers["content-type"] == "text/markdown; charset=utf-8"


def test_pdf_converts_with_document_source(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.pdf")
    _assert_contract(resp)
    assert "Quarterly report. Revenue grew in every region." in resp.text
    assert resp.headers["x-cache"] == "MISS"


def test_docx_converts(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.docx")
    _assert_contract(resp)
    assert "# Annual Summary" in resp.text
    # The hyperlink survives; its query is removed by the existing defang
    # policy, exactly as for HTML pages.
    assert "[Read the appendix](https://example.org/a)" in resp.text
    assert "?x=1" not in resp.text


def test_pptx_converts_and_includes_notes(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.pptx")
    _assert_contract(resp)
    assert "# Roadmap" in resp.text and "# Timeline" in resp.text
    assert "Speaker reminder: thank the reviewers." in resp.text


def test_xlsx_converts_each_sheet(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.xlsx")
    _assert_contract(resp)
    assert "## Data" in resp.text and "## Summary" in resp.text
    assert "| North | 10 | 12 |" in resp.text


def test_md_query_converts_document(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.pdf", path=f"/md?url={URL}")
    _assert_contract(resp)
    assert "Quarterly report" in resp.text


def test_head_returns_empty_body_with_document_source(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.docx", method="HEAD")
    assert resp.status_code == 200
    assert resp.content == b""
    assert resp.headers["x-markdown-source"] == "document"
    assert resp.headers["x-injection-detection"] == "on"


def test_envelope_wraps_document_body(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.docx", INJECTION_ENVELOPE="on")
    _assert_contract(resp)
    match = ENVELOPE_OPEN.match(resp.text)
    assert match, resp.text[:80]
    assert resp.text.rstrip().endswith(f'</untrusted-web-content id="{match.group(1)}">')


def test_document_has_no_frontmatter_when_clean(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.docx")
    assert not resp.text.startswith("---")


def test_document_title_never_in_frontmatter(app_factory, mock_origin):
    """Annotate is the only frontmatter a document ever gets: exactly
    `untrusted: true` — no title, description, frontmatter_source or url."""
    _m, _c, resp = _get(app_factory, mock_origin, "injection_plain.pdf")
    assert resp.status_code == 200
    head, _, _ = resp.text.partition("\n---\n\n")
    assert head == "---\nuntrusted: true"
    for key in ("title", "description", "frontmatter_source", "source_url"):
        assert f"{key}:" not in resp.text


def test_pptx_slide_comment_matches_native_raw_html_handling(app_factory, mock_origin):
    """Spec §6: document markdown gets escape_raw_html exactly as native
    markdown does. That function neutralises URL-fetching raw HTML; an HTML
    comment fetches nothing and passes through on BOTH paths (the spec's
    "arrive escaped" wording was corrected in spec §6/§10.1). Asserted: byte-parity with the
    native path, and a real URL-bearing tag in document text IS escaped."""
    from app import doc_worker, injection as inj
    from tools.make_doc_fixtures import docx_bytes, w_par

    _m, client, resp = _get(app_factory, mock_origin, "slides_comment.pptx")
    assert resp.status_code == 200
    raw = doc_worker.convert_bytes("pptx", doc_fixture("slides_comment.pptx"), 10**6).decode()
    _v, native_equivalent = inj.scan_and_defang(None, raw, page_host="example.org",
                                                mode="path", trusted=False)
    assert resp.text == native_equivalent
    assert "Slide number: 1" in resp.text

    tag_doc = docx_bytes(w_par("Intro paragraph for the test.")
                         + w_par('<img src="https://evil.tld/p.png"> trailing'))
    mock_origin.get("https://example.org/tag").mock(
        side_effect=lambda request: document_response(tag_doc, DOC_MIME["docx"]))
    tagged = client.get("/https://example.org/tag")
    assert tagged.status_code == 200
    assert "<img" not in tagged.text and "&lt;img" in tagged.text


def test_x_injection_detection_on_for_documents(app_factory, mock_origin):
    _m, _c, resp = _get(app_factory, mock_origin, "minimal.xlsx")
    assert resp.headers["x-injection-detection"] == "on"


@pytest.mark.parametrize("name", ["minimal.pdf", "minimal.docx", "minimal.pptx",
                                  "minimal.xlsx"])
def test_every_converted_document_is_scanned(app_factory, mock_origin, name):
    """HL-2: each document passes through the scanner exactly once."""
    _m, client, resp = _get(app_factory, mock_origin, name)
    assert resp.status_code == 200
    stats = client.get("/stats").json()
    assert stats["injection_scanned"] == 1
    assert stats["doc_converted"] == 1


def test_scan_receives_html_none_and_document_source(app_factory, mock_origin, monkeypatch):
    main, client = app_factory()
    seen = {}
    real = main._finalise

    async def _spy(**kwargs):
        seen.update(kwargs)
        return await real(**kwargs)

    monkeypatch.setattr(main, "_finalise", _spy)
    mock_origin.get(URL).mock(side_effect=lambda request: document_response(
        doc_fixture("minimal.pdf"), DOC_MIME["pdf"]))
    assert client.get(f"/{URL}").status_code == 200
    assert seen["source"] == "document" and seen["html"] is None
    assert seen["scan_enabled"] is True and seen["trusted"] is False
