"""Type detection policy (markitdown spec §3, REQ-MID-004, REQ-MID-005).

Content-Type wins; octet-stream / missing types are extension-led (final URL
path, then Content-Disposition); the magic bytes must agree; mismatches are
never reclassified; everything outside the four types keeps today's 415.
"""

import hashlib
import sys
import types

import httpx
import pytest

from app import documents
from tests.conftest import DOC_MIME, doc_fixture, document_response

FIXTURE_FOR = {"pdf": "minimal.pdf", "docx": "minimal.docx",
               "pptx": "minimal.pptx", "xlsx": "minimal.xlsx"}


def _resp(content_type=None, url="https://example.org/file", disposition=None):
    headers = httpx.Headers()
    if content_type is not None:
        headers["content-type"] = content_type
    if disposition is not None:
        headers["content-disposition"] = disposition
    return types.SimpleNamespace(headers=headers, url=httpx.URL(url))


# ---------------------------------------------------------------- unit


@pytest.mark.parametrize("kind", documents.KINDS)
def test_document_kind_for_each_allowlisted_type(kind):
    assert documents.document_kind(_resp(DOC_MIME[kind])) == kind


def test_document_kind_content_type_wins_over_extension():
    """A docx media type at /x.pdf is kind docx; magic decides the rest."""
    resp = _resp(DOC_MIME["docx"], url="https://example.org/x.pdf")
    assert documents.document_kind(resp) == "docx"


@pytest.mark.parametrize("ct", ["application/octet-stream", "binary/octet-stream", "", None])
def test_document_kind_extension_led_types(ct):
    assert documents.document_kind(_resp(ct, url="https://e.org/a/Report.PDF?x=.docx")) == "pdf"


def test_document_kind_query_is_ignored():
    assert documents.document_kind(_resp("application/octet-stream",
                                         url="https://e.org/dl?name=a.pdf")) is None


@pytest.mark.parametrize("disposition,kind", [
    ('attachment; filename="report.docx"', "docx"),
    ("attachment; filename=deck.PPTX", "pptx"),
    ("attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.xlsx", "xlsx"),
    ('inline; filename="notes.txt"', None),
    ('attachment; filename="evil.docm"', None),
])
def test_document_kind_content_disposition(disposition, kind):
    resp = _resp("application/octet-stream", url="https://e.org/download",
                 disposition=disposition)
    assert documents.document_kind(resp) == kind


def test_document_kind_overlong_disposition_is_ignored():
    value = 'attachment; filename="' + "a" * 1100 + '.pdf"'
    assert documents.document_kind(_resp("application/octet-stream",
                                         url="https://e.org/d", disposition=value)) is None


@pytest.mark.parametrize("ct", [
    "text/html", "application/zip", "application/msword", "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint", "application/vnd.ms-word.document.macroEnabled.12",
    "application/vnd.ms-excel.sheet.macroEnabled.12",
    "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
    "application/epub+zip", "image/png",
])
def test_document_kind_rejects_everything_else(ct):
    assert documents.document_kind(_resp(ct, url="https://e.org/x.pdf")) is None


@pytest.mark.parametrize("body,expected", [
    (b"%PDF-1.7\n", None),
    (b"\x00\r\n \t\f%PDF-1.4", None),
    (b"PK\x03\x04", documents.DocOutcome.MAGIC_MISMATCH),
    (b"<html>", documents.DocOutcome.MAGIC_MISMATCH),
])
def test_verify_magic_pdf(body, expected):
    assert documents.verify_magic("pdf", body) == expected


@pytest.mark.parametrize("kind", ["docx", "pptx", "xlsx"])
def test_verify_magic_ooxml(kind):
    assert documents.verify_magic(kind, b"PK\x03\x04rest") is None
    assert documents.verify_magic(kind, b"%PDF-1.4") is documents.DocOutcome.MAGIC_MISMATCH


# ------------------------------------------------------------ pipeline


@pytest.mark.parametrize("kind", documents.KINDS)
def test_each_allowlisted_media_type_routes_to_kind(app_factory, mock_origin,
                                                    worker_spawns, kind):
    _main, client = app_factory()
    url = f"https://example.org/files/doc-{kind}"
    mock_origin.get(url).mock(return_value=document_response(
        doc_fixture(FIXTURE_FOR[kind]), DOC_MIME[kind]))
    resp = client.get(f"/{url}")
    assert resp.status_code == 200, resp.text
    assert resp.headers["x-markdown-source"] == "document"
    assert worker_spawns == [kind]


def test_content_type_parameters_ignored(app_factory, mock_origin):
    _main, client = app_factory()
    mock_origin.get("https://example.org/r").mock(return_value=document_response(
        doc_fixture("minimal.pdf"), "Application/PDF ; charset=binary"))
    resp = client.get("/https://example.org/r")
    assert resp.status_code == 200
    assert "Quarterly report" in resp.text


def test_octet_stream_with_pdf_extension_converts(app_factory, mock_origin):
    _main, client = app_factory()
    mock_origin.get("https://example.org/reports/q3.pdf").mock(return_value=document_response(
        doc_fixture("minimal.pdf"), "application/octet-stream"))
    resp = client.get("/https://example.org/reports/q3.pdf")
    assert resp.status_code == 200
    assert resp.headers["x-markdown-source"] == "document"


def test_octet_stream_uses_final_url_after_redirect(app_factory, mock_origin):
    _main, client = app_factory()
    mock_origin.get("https://example.org/download").mock(
        return_value=httpx.Response(302, headers={"location": "https://cdn.example.org/f/a.pdf"}))
    mock_origin.get("https://cdn.example.org/f/a.pdf").mock(return_value=document_response(
        doc_fixture("minimal.pdf"), "application/octet-stream"))
    # ...and the reverse: a .pdf request path that lands on an extensionless URL.
    mock_origin.get("https://example.org/x.pdf").mock(
        return_value=httpx.Response(302, headers={"location": "https://cdn.example.org/blob"}))
    mock_origin.get("https://cdn.example.org/blob").mock(return_value=document_response(
        doc_fixture("minimal.pdf"), "application/octet-stream"))
    assert client.get("/https://example.org/download").status_code == 200
    resp = client.get("/https://example.org/x.pdf")
    assert resp.status_code == 415
    assert resp.text == "Unsupported content type"


def test_octet_stream_content_disposition_filename(app_factory, mock_origin):
    _main, client = app_factory()
    mock_origin.get("https://example.org/get").mock(return_value=document_response(
        doc_fixture("minimal.docx"), "application/octet-stream",
        headers={"content-disposition": 'attachment; filename="Board Minutes.docx"'}))
    resp = client.get("/https://example.org/get")
    assert resp.status_code == 200
    assert "Annual Summary" in resp.text


def test_octet_stream_unknown_extension_is_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    mock_origin.get("https://example.org/blob.bin").mock(return_value=document_response(
        doc_fixture("minimal.pdf"), "application/octet-stream"))
    resp = client.get("/https://example.org/blob.bin")
    assert resp.status_code == 415
    assert resp.text == "Unsupported content type"
    assert worker_spawns == []


def test_missing_content_type_with_docx_extension_converts(app_factory, mock_origin):
    _main, client = app_factory()
    mock_origin.get("https://example.org/minutes.docx").mock(
        return_value=document_response(doc_fixture("minimal.docx"), None))
    resp = client.get("/https://example.org/minutes.docx")
    assert resp.status_code == 200
    assert resp.headers["x-markdown-source"] == "document"


@pytest.mark.parametrize("ct,path", [
    ("application/vnd.ms-word.document.macroEnabled.12", "a.docm"),
    ("application/vnd.ms-excel.sheet.macroEnabled.12", "a.xlsm"),
    ("application/vnd.ms-powerpoint.presentation.macroEnabled.12", "a.pptm"),
    ("application/octet-stream", "a.docm"),
    ("application/octet-stream", "a.dotx"),
])
def test_macro_enabled_types_are_415(app_factory, mock_origin, worker_spawns, ct, path):
    _main, client = app_factory()
    mock_origin.get(f"https://example.org/{path}").mock(
        return_value=document_response(doc_fixture("minimal.docx"), ct))
    resp = client.get(f"/https://example.org/{path}")
    assert resp.status_code == 415
    assert worker_spawns == []


@pytest.mark.parametrize("ct", ["application/msword", "application/vnd.ms-excel",
                                "application/vnd.ms-powerpoint"])
def test_legacy_office_types_are_415(app_factory, mock_origin, worker_spawns, ct):
    _main, client = app_factory()
    mock_origin.get("https://example.org/legacy").mock(
        return_value=document_response(b"\xd0\xcf\x11\xe0legacy", ct))
    assert client.get("/https://example.org/legacy").status_code == 415
    assert worker_spawns == []


def test_application_zip_is_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    mock_origin.get("https://example.org/a.docx").mock(
        return_value=document_response(doc_fixture("minimal.docx"), "application/zip"))
    assert client.get("/https://example.org/a.docx").status_code == 415
    assert worker_spawns == []


def test_pdf_declared_with_zip_body_is_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    mock_origin.get("https://example.org/r").mock(
        return_value=document_response(doc_fixture("minimal.docx"), DOC_MIME["pdf"]))
    resp = client.get("/https://example.org/r")
    assert resp.status_code == 415
    assert resp.text == "Unsupported content type"
    assert worker_spawns == []


def test_docx_declared_with_pdf_body_is_415(app_factory, mock_origin, worker_spawns):
    _main, client = app_factory()
    mock_origin.get("https://example.org/r").mock(
        return_value=document_response(doc_fixture("minimal.pdf"), DOC_MIME["docx"]))
    assert client.get("/https://example.org/r").status_code == 415
    assert worker_spawns == []


def test_docx_declared_xlsx_parts_is_415(app_factory, mock_origin, worker_spawns):
    """The OOXML kind-mismatch check: a docx declaration whose zip holds
    xl/workbook.xml and no word/document.xml is refused, not reclassified."""
    _main, client = app_factory()
    mock_origin.get("https://example.org/r.docx").mock(
        return_value=document_response(doc_fixture("minimal.xlsx"), DOC_MIME["docx"]))
    resp = client.get("/https://example.org/r.docx")
    assert resp.status_code == 415
    assert worker_spawns == []


@pytest.mark.parametrize("ct", ["application/octet-stream",
                                "application/octet-stream; x=text/html"])
def test_html_body_on_pdf_url_with_octet_stream_is_415(app_factory, mock_origin,
                                                       worker_spawns, ct):
    _main, client = app_factory()
    mock_origin.get("https://example.org/r.pdf").mock(
        return_value=document_response(b"<html><body>not a pdf</body></html>", ct))
    resp = client.get("/https://example.org/r.pdf")
    assert resp.status_code == 415
    assert worker_spawns == []


def test_415_body_is_constant_and_never_echoes_type(app_factory, mock_origin):
    _main, client = app_factory()
    hostile = "application/pdf-IGNORE-THIS-MARKER"
    mock_origin.get("https://example.org/r").mock(
        return_value=document_response(b"%PDF-1.4", hostile))
    mock_origin.get("https://example.org/m").mock(
        return_value=document_response(b"PK\x03\x04", "application/pdf; x=MARKER2"))
    for path in ("/https://example.org/r", "/https://example.org/m"):
        resp = client.get(path)
        assert resp.status_code == 415
        assert resp.text == "Unsupported content type"
        assert "MARKER" not in resp.text
        assert not any("MARKER" in v for v in resp.headers.values())


@pytest.mark.parametrize("kind", documents.KINDS)
def test_streaminfo_built_from_constants_only(app_factory, mock_origin, monkeypatch, kind):
    """Worker argv carries only the kind and integers, and stdin is exactly the
    document bytes — no URL, filename or Content-Type reaches the child. In
    the worker, the converter receives a StreamInfo whose mimetype and
    extension are exactly the parent's canonical constants for ``kind`` and
    whose every other field is unset."""
    import dataclasses

    from markitdown import DocumentConverterResult

    from app import doc_worker

    probe = (
        "import hashlib, json, sys;"
        "d = sys.stdin.buffer.read();"
        "print('probe ' + json.dumps({'sha': hashlib.sha256(d).hexdigest(),"
        " 'argv': sys.argv[1:]}))"
    )
    seen = []

    def _argv(kind, mem_mb, cpu_soft, max_output):
        seen.append((kind, mem_mb, cpu_soft, max_output))
        return [sys.executable, "-c", probe, kind, str(mem_mb), str(cpu_soft), str(max_output)]

    monkeypatch.setattr(documents, "_worker_argv", _argv)
    _main, client = app_factory()
    body = doc_fixture(FIXTURE_FOR[kind])
    url = f"https://example.org/ORIGINTOKEN/q.{kind}?FILETOKEN=1"
    mock_origin.get(url).mock(return_value=document_response(
        body, f"{DOC_MIME[kind]}; name=CTTOKEN",
        headers={"content-disposition": f'attachment; filename="DISPTOKEN.{kind}"'}))
    resp = client.get(f"/{url}")
    assert resp.status_code == 200, resp.text
    assert hashlib.sha256(body).hexdigest() in resp.text
    for token in ("ORIGINTOKEN", "FILETOKEN", "CTTOKEN", "DISPTOKEN", "example.org"):
        assert token not in resp.text
    (argv_kind, mem_mb, cpu_soft, max_output), = seen
    assert argv_kind == kind
    assert all(isinstance(v, int) for v in (mem_mb, cpu_soft, max_output))

    # Worker side: what the ONE converter for this kind actually receives.
    captured = []

    def _convert(self, file_stream, stream_info, **kwargs):
        captured.append((file_stream.read(), stream_info))
        return DocumentConverterResult(markdown="ok")

    monkeypatch.setattr(doc_worker.load_converter(kind), "convert", _convert)
    assert doc_worker.convert_bytes(kind, body, 100) == b"ok"
    (data, info), = captured
    assert data == body
    assert info.mimetype == documents.CANON_MIME[kind]
    assert info.extension == documents.CANON_EXT[kind]
    others = {f.name: getattr(info, f.name) for f in dataclasses.fields(info)
              if f.name not in ("mimetype", "extension")}
    assert others and all(v is None for v in others.values()), others
