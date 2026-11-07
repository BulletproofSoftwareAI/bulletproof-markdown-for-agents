"""Document caching (markitdown spec §8.1; REQ-MID-015)."""

import re

from tests.conftest import DOC_MIME, doc_fixture, document_response

URL = "https://example.org/r.pdf"
NONCE = re.compile(r'<untrusted-web-content id="([0-9a-f]{16})">')


def _serve(mock_origin, name="minimal.pdf", url=URL):
    kind = name.rsplit(".", 1)[1]
    route = mock_origin.get(url)
    route.mock(side_effect=lambda request: document_response(doc_fixture(name), DOC_MIME[kind]))
    return route


def test_document_cached_and_hit_replays_with_fresh_nonce(app_factory, mock_origin,
                                                          worker_spawns):
    _main, client = app_factory(INJECTION_ENVELOPE="on")
    route = _serve(mock_origin)
    first = client.get(f"/{URL}")
    second = client.get(f"/{URL}")
    assert (first.headers["x-cache"], second.headers["x-cache"]) == ("MISS", "HIT")
    assert first.headers["x-markdown-source"] == second.headers["x-markdown-source"] == "document"
    assert second.headers["x-injection-detection"] == "on"
    n1, n2 = NONCE.search(first.text).group(1), NONCE.search(second.text).group(1)
    assert n1 != n2
    assert first.text.replace(n1, "N") == second.text.replace(n2, "N")
    assert worker_spawns == ["pdf"]
    assert route.call_count == 1


def test_blocked_document_not_cached(app_factory, mock_origin, worker_spawns):
    main, client = app_factory()
    _serve(mock_origin, "injection_mixed.docx", url=URL)
    assert client.get(f"/{URL}").status_code == 403
    assert client.get(f"/{URL}").status_code == 403
    assert len(main._cache) == 0
    assert worker_spawns == ["docx", "docx"]


def test_cached_document_not_served_to_header_mode(app_factory, mock_origin, worker_spawns):
    """Path mode caches; an untrusted mode-2 request for the same URL (same
    cache key) gets the 415 it would get on its own; path mode still HITs."""
    main, client = app_factory()
    _serve(mock_origin)
    assert client.get(f"/{URL}").headers["x-cache"] == "MISS"
    header = client.get("/", headers={"X-Original-URL": URL})
    assert header.status_code == 415
    assert header.text == "Unsupported content type"
    assert len(main._cache) == 1  # not evicted
    again = client.get(f"/{URL}")
    assert again.headers["x-cache"] == "HIT"
    assert worker_spawns == ["pdf"]


def test_annotate_verdict_replayed_on_hit(app_factory, mock_origin):
    _main, client = app_factory()
    _serve(mock_origin, "injection_plain.pdf")
    first = client.get(f"/{URL}")
    second = client.get(f"/{URL}")
    assert second.headers["x-cache"] == "HIT"
    assert first.text.startswith("---\nuntrusted: true\n---\n\n")
    assert second.text == first.text
    assert second.headers["x-injection-detection"] == "on"


def test_document_cache_miss_when_documents_disabled(app_factory, mock_origin):
    """Defensive scope rule: a document entry is never served when doc_ok is
    False, whatever the reason."""
    main, client = app_factory()
    _serve(mock_origin)
    assert client.get(f"/{URL}").status_code == 200
    main.DOCUMENTS_ENABLED = False
    resp = client.get(f"/{URL}")
    assert resp.status_code == 415
