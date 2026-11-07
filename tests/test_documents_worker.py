"""MarkItDown configuration (markitdown spec §5, §6; REQ-MID-007, 013, 026, 027).

The worker constructs exactly one converter and never a ``MarkItDown`` or
``Magika``; the parent never imports markitdown at all.
"""

import importlib.metadata
import inspect
import io
import json
import pathlib
import subprocess
import sys

import pytest
from packaging.version import Version

from app import doc_worker, documents
from tests.conftest import doc_fixture

REPO = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = {"pdf": "minimal.pdf", "docx": "minimal.docx",
            "pptx": "minimal.pptx", "xlsx": "minimal.xlsx"}


def test_markitdown_version_pinned():
    import markitdown

    assert markitdown.__version__ == "0.1.8"


@pytest.mark.parametrize("kind", documents.KINDS)
def test_converter_classes_exposed(kind):
    cls = doc_worker.load_converter(kind)
    assert cls.__name__ == doc_worker.CONVERTER_CLASS[kind]
    params = inspect.signature(cls.convert).parameters
    assert list(params)[:3] == ["self", "file_stream", "stream_info"]
    assert any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    module, marker = doc_worker.DEPENDENCY_MARKERS[kind]
    assert getattr(importlib.import_module(module), marker) is None, \
        f"{kind}: markitdown swallowed a dependency import failure"


def test_worker_constants_match_parent():
    """doc_worker runs under -I and cannot import documents; its duplicated
    constants must not drift."""
    assert doc_worker.KINDS == documents.KINDS
    assert doc_worker.CANON_MIME == documents.CANON_MIME
    assert doc_worker.CANON_EXT == documents.CANON_EXT
    assert doc_worker.WORKER_ENV == documents.worker_env()
    for name in ("EXIT_OK", "EXIT_EXCEPTION", "EXIT_OUTPUT_TOO_LARGE", "EXIT_BAD_ARGV",
                 "EXIT_SANDBOX"):
        assert getattr(doc_worker, name) == getattr(documents, name), name


def test_parent_never_imports_markitdown():
    code = ("import sys, app.main, app.documents;"
            "print(sorted(m for m in sys.modules if m.split('.')[0] in"
            " ('markitdown', 'magika', 'onnxruntime', 'pdfminer', 'mammoth')))")
    out = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True,
                         text=True, check=True)
    assert out.stdout.strip() == "[]", out.stdout


@pytest.mark.parametrize("kind", documents.KINDS)
def test_markitdown_class_never_instantiated(monkeypatch, kind):
    import magika
    import markitdown

    def _forbidden(*args, **kwargs):
        raise AssertionError("must not be constructed")

    monkeypatch.setattr(markitdown.MarkItDown, "__init__", _forbidden)
    monkeypatch.setattr(magika.Magika, "__init__", _forbidden)
    out = doc_worker.convert_bytes(kind, doc_fixture(FIXTURES[kind]), 2_000_000)
    assert out.strip()


def test_unused_native_code_stays_unused():
    """MID-C5 / REQ-MID-027: after conversion of every kind, pypdfium2 was
    never imported and no onnxruntime InferenceSession was constructed.
    Runs in a fresh interpreter so sys.modules is the worker's own."""
    code = f"""
import json, sys
sys.path.insert(0, {str(REPO / 'app')!r})
import onnxruntime
def _forbidden(*a, **k):
    raise AssertionError("InferenceSession constructed")
onnxruntime.InferenceSession.__init__ = _forbidden
import doc_worker
fixtures = {json.dumps({k: str(REPO / 'tests/fixtures/documents' / v) for k, v in FIXTURES.items()})}
sizes = {{}}
for kind, path in fixtures.items():
    sizes[kind] = len(doc_worker.convert_bytes(kind, open(path, 'rb').read(), 2_000_000))
print(json.dumps({{"pypdfium2": "pypdfium2" in sys.modules, "sizes": sizes}}))
"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         check=True)
    result = json.loads(out.stdout.strip().splitlines()[-1])
    assert result["pypdfium2"] is False
    assert all(size > 0 for size in result["sizes"].values()), result


def test_keep_data_uris_false_passed(monkeypatch):
    from markitdown import DocumentConverterResult
    from markitdown.converters import PdfConverter

    seen = {}

    def _convert(self, file_stream, stream_info, **kwargs):
        seen.update(kwargs, mimetype=stream_info.mimetype, extension=stream_info.extension,
                    url=stream_info.url, filename=stream_info.filename)
        return DocumentConverterResult(markdown="ok")

    monkeypatch.setattr(PdfConverter, "convert", _convert)
    doc_worker.convert_bytes("pdf", b"%PDF-1.4", 100)
    assert seen["keep_data_uris"] is False
    assert seen["mimetype"] == "application/pdf" and seen["extension"] == ".pdf"
    assert seen["url"] is None and seen["filename"] is None
    for forbidden in ("llm_client", "llm_model", "docintel_endpoint", "cu_endpoint",
                      "exiftool_path"):
        assert forbidden not in seen


def test_result_title_discarded(monkeypatch):
    from markitdown import DocumentConverterResult
    from markitdown.converters import DocxConverter

    monkeypatch.setattr(DocxConverter, "convert", lambda self, fs, si, **kw:
                        DocumentConverterResult(markdown="body text", title="TITLE-MARKER"))
    assert doc_worker.convert_bytes("docx", b"PK", 100) == b"body text"


@pytest.mark.parametrize("kind", documents.KINDS)
def test_real_documents_have_no_title(kind):
    """§6, verified at 0.1.8: no converter reads document properties."""
    cls = doc_worker.load_converter(kind)
    from markitdown import StreamInfo

    result = cls().convert(io.BytesIO(doc_fixture(FIXTURES[kind])),
                           StreamInfo(mimetype=doc_worker.CANON_MIME[kind],
                                      extension=doc_worker.CANON_EXT[kind]),
                           keep_data_uris=False)
    assert result.title is None


@pytest.mark.parametrize("name", [
    "minimal.pdf", "minimal.docx", "minimal.pptx", "minimal.xlsx",
    "exfil_links.docx", "slides_comment.pptx",
])
def test_output_matches_markitdown_normalisation(name):
    """The direct converter call plus our copied normalisation equals what
    MarkItDown itself returns for the same file (constructed HERE only)."""
    from markitdown import MarkItDown, StreamInfo

    kind = name.rsplit(".", 1)[1]
    data = doc_fixture(name)
    expected = MarkItDown(enable_plugins=False).convert_stream(
        io.BytesIO(data), stream_info=StreamInfo(mimetype=doc_worker.CANON_MIME[kind],
                                                 extension=doc_worker.CANON_EXT[kind]),
        keep_data_uris=False).text_content
    assert doc_worker.convert_bytes(kind, data, 2_000_000) == expected.encode("utf-8")


def test_output_over_cap_raises():
    with pytest.raises(doc_worker.OutputTooLarge):
        doc_worker.convert_bytes("pdf", doc_fixture("minimal.pdf"), 10)


def test_zip_part_names_case_insensitive():
    from tools.make_doc_fixtures import zip_bytes

    data = zip_bytes([("[content_types].XML", b"<Types/>"),
                      ("WORD/Document.xml", b"<w:document/>")])
    assert documents.zip_precheck("docx", data, max_entries=10, max_uncompressed=10**6,
                                  max_ratio=100) is None


# --------------------------------------------------------------- MID-C4


FLOORS = {"mammoth": "1.11.0", "pdfminer.six": "20260107", "pillow": "12.3.0"}


@pytest.mark.parametrize("dist,floor", sorted(FLOORS.items()))
def test_parser_version_floors(dist, floor):
    assert Version(importlib.metadata.version(dist)) >= Version(floor)


def test_requirements_in_declares_floors_with_cve_comments():
    text = (REPO / "app" / "requirements.in").read_text()
    assert "mammoth>=1.11.0" in text and "CVE-2025-11849" in text
    assert "pdfminer.six>=20260107" in text and "CVE-2025-64512" in text
    assert "pillow>=13.0.0" in text  # raised from 12.3.0 on 2026-10-29 (trivy HIGH/CRITICAL)
    assert "markitdown[pdf,docx,pptx,xlsx]==0.1.8" in text
    assert "pyseccomp==0.1.2" in text


def test_committed_fixtures_match_generator():
    """The committed bytes are exactly what tools/make_doc_fixtures.py emits,
    so every fixture can be reviewed and regenerated."""
    from tools.make_doc_fixtures import OUT, build_all

    built = build_all()
    committed = {str(p.relative_to(OUT)) for p in OUT.rglob("*") if p.is_file()}
    assert committed == set(built)
    for name, data in built.items():
        assert (OUT / name).read_bytes() == data, name


# --------------------------------------------------------- SBOM (MID-C5)

SBOM = REPO / "docs" / "sbom" / "2026-11-05-markdown-for-agents-image.cdx.json"


def test_sbom_records_bundled_native_versions():
    """REQ-MID-027: the SBOM names the PDFium and Pillow native libraries."""
    components = json.loads(SBOM.read_text())["components"]
    native = {c["name"]: c for c in components if "description" in c}
    assert native["pdfium"]["description"].startswith("bundled in pypdfium2")
    assert native["libjpeg_turbo"]["description"].startswith("bundled in pillow")
    assert Version(native["expat"]["version"]) >= Version("2.6")
    assert "libseccomp" in native


def test_sbom_matches_the_lock():
    """Every locked package appears in the SBOM at its locked version, and
    every Python component carries a licence (OD-19 ledger)."""
    import re

    lock = dict(re.findall(r"^([A-Za-z0-9_.\-]+)==([^\s\\]+)",
                           (REPO / "app" / "requirements.txt").read_text(), re.M))
    norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()  # noqa: E731
    sbom = {norm(c["name"]): c for c in json.loads(SBOM.read_text())["components"]
            if "purl" in c}
    for name, version in lock.items():
        assert norm(name) in sbom, name
        assert sbom[norm(name)]["version"] == version, name
    for comp in sbom.values():
        assert comp["licenses"][0]["license"]["name"] != "UNKNOWN", comp["name"]
