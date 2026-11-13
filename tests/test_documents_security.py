"""SSRF, injection and parser attacks on the document path (markitdown spec
§10.2; REQ-MID-012, 014, 018, 028, 029, 030)."""

import asyncio
import io
import logging
import os
import socket
import sys
import time
import zipfile
import zlib

import httpcore
import pytest

from app import documents
from tests.conftest import DOC_MIME, doc_fixture, document_response
from tools.make_doc_fixtures import EXFIL_URL, ascii_mixed_parts, pdf_bytes

PUBLIC_A = "93.184.216.34"
PUBLIC_B = "93.184.216.35"


# --------------------------------------------------------------------------
# SSRF: the real PinnedDNSBackend over a scripted network
# --------------------------------------------------------------------------


class _ScriptedNetwork(httpcore.AsyncNetworkBackend):
    """Stands in for the socket layer UNDER PinnedDNSBackend: the pinned
    backend still resolves and refuses; only an allowed dial reaches here."""

    def __init__(self, by_ip: dict[str, bytes]):
        self.by_ip = by_ip
        self.dialled: list[str] = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        self.dialled.append(host)
        return httpcore.AsyncMockStream([self.by_ip[host]])

    async def sleep(self, seconds):
        await asyncio.sleep(seconds)


def _http(status: int, headers: dict, body: bytes = b"") -> bytes:
    head = f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n"
    head += "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    return head.encode() + b"\r\n" + body


@pytest.fixture
def scripted_network(monkeypatch):
    def _install(dns: dict[str, str], by_ip: dict[str, bytes]) -> _ScriptedNetwork:
        def _resolve(host, *args, **kwargs):
            ip = dns.get(host, host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

        network = _ScriptedNetwork(by_ip)
        monkeypatch.setattr(socket, "getaddrinfo", _resolve)
        monkeypatch.setattr(httpcore, "AnyIOBackend", lambda: network)
        return network
    return _install


@pytest.mark.parametrize("target", ["http://127.0.0.1/x.pdf",
                                    "http://169.254.169.254/latest/x.pdf",
                                    "http://internal.example/x.pdf"])
def test_redirect_to_private_ip_document_is_blocked(app_factory, scripted_network,
                                                    worker_spawns, target):
    network = scripted_network(
        {"public.example": PUBLIC_A, "internal.example": "10.0.0.7"},
        {PUBLIC_A: _http(302, {"Location": target})},
    )
    _main, client = app_factory()
    resp = client.get("/http://public.example/r")
    assert resp.status_code == 502
    assert resp.text == "Origin unreachable"
    assert network.dialled == [PUBLIC_A]  # the private hop was never dialled
    assert worker_spawns == []


def test_redirect_to_metadata_ip_document_blocked(app_factory, scripted_network,
                                                  worker_spawns):
    network = scripted_network(
        {"public.example": PUBLIC_A},
        {PUBLIC_A: _http(302, {"Location": "http://169.254.169.254/doc.pdf"})},
    )
    _main, client = app_factory()
    assert client.get("/md?url=http://public.example/r").status_code == 502
    assert network.dialled == [PUBLIC_A]
    assert worker_spawns == []


def test_redirect_public_to_public_pdf_is_scanned(app_factory, scripted_network,
                                                  worker_spawns):
    network = scripted_network(
        {"public.example": PUBLIC_A, "cdn.example": PUBLIC_B},
        {PUBLIC_A: _http(302, {"Location": "http://cdn.example/r.pdf"}),
         PUBLIC_B: _http(200, {"Content-Type": "application/pdf"},
                         doc_fixture("minimal.pdf"))},
    )
    _main, client = app_factory()
    resp = client.get("/http://public.example/r")
    assert resp.status_code == 200
    assert resp.headers["x-markdown-source"] == "document"
    assert resp.headers["x-injection-detection"] == "on"
    assert network.dialled == [PUBLIC_A, PUBLIC_B]
    assert worker_spawns == ["pdf"]


# --------------------------------------------------------------------------
# Injection
# --------------------------------------------------------------------------


def _serve(mock_origin, name, ct=None, url="https://example.org/doc"):
    kind = name.rsplit(".", 1)[1]
    mock_origin.get(url).mock(side_effect=lambda request: document_response(
        doc_fixture(name), ct or DOC_MIME[kind]))


def test_injection_mixed_docx_blocked_403_empty_body(app_factory, mock_origin):
    main, client = app_factory()
    _serve(mock_origin, "injection_mixed.docx")
    resp = client.get("/https://example.org/doc")
    assert resp.status_code == 403
    assert resp.content == b""
    assert resp.headers["x-injection-blocked"] == "policy"
    assert resp.headers["x-injection-detection"] == "on"
    assert len(main._cache) == 0  # blocks are never cached
    stats = client.get("/stats").json()
    assert stats["injection_blocked"] == 1 and stats["errors"] == 0
    assert stats["doc_converted"] == 1


def test_injection_plain_pdf_annotated_untrusted_true(app_factory, mock_origin):
    _main, client = app_factory()
    _serve(mock_origin, "injection_plain.pdf")
    resp = client.get("/https://example.org/doc")
    assert resp.status_code == 200
    assert resp.text.startswith("---\nuntrusted: true\n---\n\n")
    assert "title" not in resp.text.split("---")[1]


def test_exfil_links_defanged(app_factory, mock_origin):
    _main, client = app_factory(INJECTION_ENVELOPE="on")
    _serve(mock_origin, "exfil_links.docx")
    resp = client.get("/https://example.org/doc")
    assert resp.status_code == 200
    body = resp.text
    assert "file:" not in body
    assert "javascript:" not in body
    assert "?d=SECRET" not in body
    assert "base64," not in body and "data:image" not in body
    assert "Reference links" in body


def test_document_scan_timeout_fails_closed(app_factory, mock_origin, monkeypatch):
    main, client = app_factory()

    async def _timeout(*args, **kwargs):
        raise asyncio.TimeoutError()

    monkeypatch.setattr(main, "_scan_in_executor", _timeout)
    _serve(mock_origin, "minimal.docx")
    resp = client.get("/https://example.org/doc")
    assert resp.status_code == 403
    assert resp.content == b""
    assert resp.headers["x-injection-blocked"] == "scan_timeout"


def test_document_detector_error_fails_closed(app_factory, mock_origin, monkeypatch):
    main, client = app_factory()

    async def _boom(*args, **kwargs):
        raise IndexError("detector bug")

    monkeypatch.setattr(main, "_scan_in_executor", _boom)
    _serve(mock_origin, "minimal.docx")
    resp = client.get("/https://example.org/doc")
    assert resp.status_code == 403
    assert resp.headers["x-injection-blocked"] == "detector_error"


def test_document_log_line_has_no_content(app_factory, mock_origin, caplog):
    """MID-C10: asserted on the `doc` line only (the `Fetching` line carries
    the host; see tests/test_url_log_privacy.py)."""
    _main, client = app_factory()
    url = "https://example.org/URLMARKER/report.pdf"
    mock_origin.get(url).mock(side_effect=lambda request: document_response(
        doc_fixture("minimal.pdf"), "application/pdf; name=CTMARKER",
        headers={"content-disposition": 'attachment; filename="FILEMARKER.pdf"'}))
    with caplog.at_level(logging.INFO, logger="mfa"):
        assert client.get(f"/{url}").status_code == 200
    doc_lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("doc ")]
    assert len(doc_lines) == 1
    line = doc_lines[0]
    for marker in ("URLMARKER", "example.org", "CTMARKER", "FILEMARKER", "Quarterly",
                   "report.pdf"):
        assert marker not in line
    assert line.startswith("doc kind=pdf outcome=ok bytes=")
    assert "urlhash=" in line


def test_scan_line_carries_source_document(app_factory, mock_origin, inj_caplog):
    _main, client = app_factory()
    _serve(mock_origin, "injection_mixed.docx")
    assert client.get("/https://example.org/doc").status_code == 403
    assert "source=document" in inj_caplog.text


# --------------------------------------------------------------------------
# MID-C8 / REQ-MID-030: hidden document channels reach the scanner
# --------------------------------------------------------------------------

HIDDEN = sorted(p.name for p in (doc_fixture.__globals__["DOC_FIXTURES"] / "hidden").iterdir())


@pytest.mark.parametrize("name", HIDDEN)
def test_hidden_channel_with_mixed_payload_is_blocked(app_factory, mock_origin, name):
    _main, client = app_factory()
    _serve(mock_origin, f"hidden/{name}", ct=DOC_MIME[name.rsplit(".", 1)[1]])
    resp = client.get("/https://example.org/doc")
    assert resp.status_code == 403, (name, resp.status_code)
    assert resp.content == b""
    assert resp.headers["x-injection-blocked"] == "policy"


def test_every_named_hidden_channel_has_a_fixture():
    expected = {
        "pdf_invisible.pdf", "pdf_white.pdf", "pdf_offpage.pdf", "pdf_hidden_layer.pdf",
        "pptx_hidden_slide.pptx", "pptx_notes.pptx", "pptx_alt_text.pptx",
        "xlsx_hidden_sheet.xlsx", "xlsx_very_hidden_sheet.xlsx",
        "docx_vanish.docx", "docx_footnote.docx",
    }
    assert set(HIDDEN) == expected


def test_followup_ticket_exists():
    """OD-MID-5 option C is ticketed before Gate 3 (MID-C8)."""
    path = doc_fixture.__globals__["DOC_FIXTURES"].parents[2] / "docs" / "followups" / \
        "document-hidden-channel-detectors.md"
    assert path.is_file() and path.stat().st_size > 0


# --------------------------------------------------------------------------
# MID-C6 / REQ-MID-028: XML entity attacks, per kind
# --------------------------------------------------------------------------

_LAUGHS = (
    '<!DOCTYPE lolz [<!ENTITY lol "lol">'
    + "".join(f'<!ENTITY lol{i} "{("&lol" + (str(i - 1) if i > 1 else "") + ";") * 10}">'
              for i in range(1, 10))
    + "]>"
)


def _replace_member(data: bytes, name: str, content: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(out, "w",
                                                                    zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            dst.writestr(info.filename, content if info.filename == name
                         else src.read(info.filename))
    return out.getvalue()


def _with_doctype(xml: bytes, doctype: str, entity_ref: str) -> bytes:
    """Insert ``doctype`` after the XML declaration and ``entity_ref`` as text
    in the first text node."""
    decl_end = xml.index(b"?>") + 2 if xml.startswith(b"<?xml") else 0
    out = xml[:decl_end] + doctype.encode() + xml[decl_end:]
    for tag in (b"<w:t xml:space=\"preserve\">", b"<a:t>", b"<t>", b"<t xml:space=\"preserve\">"):
        idx = out.find(tag)
        if idx >= 0:
            pos = idx + len(tag)
            return out[:pos] + entity_ref.encode() + out[pos:]
    raise AssertionError("no text node")


def _member(data: bytes, name: str) -> bytes:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return zf.read(name)


def _attack_doc(kind: str, part: str, doctype: str, ref: str) -> bytes:
    base = {"docx": doc_fixture("hidden/docx_footnote.docx"),
            "pptx": doc_fixture("minimal.pptx"),
            "xlsx": doc_fixture("minimal.xlsx")}[kind]
    if part == "word/styles.xml":
        styles = _member(base, part)
        decl_end = styles.index(b"?>") + 2
        attacked = styles[:decl_end] + doctype.encode() + styles[decl_end:]
        attacked = attacked.replace(b'w:val="heading 1"', f'w:val="{ref}"'.encode())
        return _replace_member(base, part, attacked)
    return _replace_member(base, part, _with_doctype(_member(base, part), doctype, ref))


ATTACK_PARTS = [
    ("docx", "word/document.xml"),
    ("docx", "word/footnotes.xml"),   # markitdown pre-process path (bs4/lxml)
    ("docx", "word/styles.xml"),      # markitdown pre-process path (lxml)
    ("pptx", "ppt/slides/slide1.xml"),
    ("xlsx", "xl/worksheets/sheet1.xml"),  # openpyxl writes inline strings
]


@pytest.mark.parametrize("kind,part", ATTACK_PARTS)
def test_billion_laughs_is_rejected_quickly(app_factory, mock_origin, kind, part):
    data = _attack_doc(kind, part, _LAUGHS, "&lol9;")
    _main, client = app_factory(DOC_CONVERT_TIMEOUT="20")
    mock_origin.get("https://example.org/doc").mock(
        side_effect=lambda request: document_response(data, DOC_MIME[kind]))
    start = time.monotonic()
    resp = client.get("/https://example.org/doc")
    elapsed = time.monotonic() - start
    assert elapsed < 20
    # Measured at the locked versions: mammoth/expat (DOCX, incl. both
    # pre-process parts), python-pptx/lxml and openpyxl/defusedxml all refuse
    # the document outright, so MID-C6's "422 within the timeout" holds exactly.
    assert resp.status_code == 422, resp.status_code
    assert resp.text == "Document could not be converted"


@pytest.fixture
def canary_listener():
    """A real TCP listener: any XXE fetch would connect here."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.5)
    yield srv
    srv.close()


@pytest.mark.parametrize("kind,part", ATTACK_PARTS)
def test_xxe_file_and_http_entities_go_nowhere(app_factory, mock_origin, canary_listener,
                                               kind, part, monkeypatch):
    # The canary is a REAL socket: let the test's own resolver alone.
    port = canary_listener.getsockname()[1]
    doctype = (f'<!DOCTYPE x [<!ENTITY xfile SYSTEM "file:///etc/passwd">'
               f'<!ENTITY xnet SYSTEM "http://127.0.0.1:{port}/xxe">]>')
    data = _attack_doc(kind, part, doctype, "&xfile;&xnet;")
    _main, client = app_factory()
    mock_origin.get("https://example.org/doc").mock(
        side_effect=lambda request: document_response(data, DOC_MIME[kind]))
    resp = client.get("/https://example.org/doc")
    assert resp.status_code in (200, 422)
    assert b"root:" not in resp.content and b"/bin/" not in resp.content
    with pytest.raises(socket.timeout):
        conn, _ = canary_listener.accept()
        conn.close()


# --------------------------------------------------------------------------
# MID-C7 / REQ-MID-029: PDF FlateDecode bomb
# --------------------------------------------------------------------------


def _flate_bomb(expanded: int) -> bytes:
    comp = zlib.compressobj(9)
    chunk = b"\x00" * (1 << 20)
    parts = [comp.compress(chunk) for _ in range(expanded // len(chunk))]
    parts.append(comp.flush())
    return b"".join(parts)


@pytest.mark.skipif(sys.platform != "linux", reason="RLIMIT_DATA is only enforced on Linux")
def test_pdf_flate_bomb_contained(app_factory, mock_origin, monkeypatch):
    stream = _flate_bomb(1 << 30)  # ~1 MB that expands to 1 GB
    assert len(stream) < 2_000_000
    data = pdf_bytes(b"", raw_stream=stream)
    pids = []
    real = documents.run_worker

    async def _wrapped(kind, body, **kwargs):
        res = await real(kind, body, **kwargs)
        pids.append(res.pid)
        return res

    monkeypatch.setattr(documents, "run_worker", _wrapped)
    main, client = app_factory(DOC_CONVERT_TIMEOUT="20")
    parent = os.getpid()
    mock_origin.get("https://example.org/bomb.pdf").mock(
        side_effect=lambda request: document_response(data, "application/pdf"))
    resp = client.get("/https://example.org/bomb.pdf")
    assert resp.status_code in (422, 504)
    with pytest.raises(ProcessLookupError):
        os.kill(pids[0], 0)
    assert os.getpid() == parent
    assert client.get("/health").status_code == 200


def test_pdf_flate_bomb_fixture_shape():
    """Platform-independent guard on the bomb itself (the containment test
    above runs on Linux, where RLIMIT_DATA is enforced)."""
    stream = _flate_bomb(64 << 20)
    assert len(zlib.decompress(stream)) == 64 << 20
    assert pdf_bytes(b"", raw_stream=stream).startswith(b"%PDF-")


def test_mixed_payload_constants_are_ascii():
    """The PDF fixtures use a WinAnsi Type1 font: the payload must be ASCII."""
    for part in ascii_mixed_parts():
        part.encode("ascii")
    assert EXFIL_URL in ascii_mixed_parts()[-1]
