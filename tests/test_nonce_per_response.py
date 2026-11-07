"""A-8/B — the envelope nonce is minted per RESPONSE, including cache hits.

The nonce used to be generated once and stored inside the cached body, so
every cache HIT replayed it — a page author who saw one response learned the
fence id for every later reader. The cache now holds the UNWRAPPED (defanged)
body plus frontmatter and the envelope decision; each response is wrapped
with a fresh make_nonce().
"""

import re

import pytest

from tests.conftest import CLEAN_PAGE, EXFIL_PAGE, html_response

URL = "https://a.tld/x"
_NONCE = re.compile(r'id="([0-9a-f]{16})"')


def _nonces(body: str) -> list[str]:
    return _NONCE.findall(body)


@pytest.mark.parametrize("detection", ["on", "off"])
@pytest.mark.parametrize("page", [CLEAN_PAGE, EXFIL_PAGE], ids=["clean", "annotated"])
def test_cache_hit_gets_a_fresh_nonce_and_identical_content(app_factory, mock_origin,
                                                            detection, page):
    route = mock_origin.get(URL).mock(return_value=html_response(page))
    _, client = app_factory(INJECTION_ENVELOPE="on", INJECTION_DETECTION=detection)
    first = client.get(f"/{URL}")
    second = client.get(f"/{URL}")
    assert route.call_count == 1
    assert (first.headers["X-Cache"], second.headers["X-Cache"]) == ("MISS", "HIT")

    n1, n2 = _nonces(first.text), _nonces(second.text)
    assert len(n1) == 2 and n1[0] == n1[1], "open and close tags share one nonce"
    assert len(n2) == 2 and n2[0] == n2[1]
    assert n1[0] != n2[0], "cache hit replayed the stored nonce"
    assert first.text.replace(n1[0], "N") == second.text.replace(n2[0], "N")
    for name in ("X-Markdown-Tokens", "X-Markdown-Source", "X-Injection-Signals",
                 "X-Injection-Score", "X-Injection-Detection"):
        assert first.headers.get(name) == second.headers.get(name), name


def test_every_hit_is_distinct(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_ENVELOPE="on")
    seen = {_nonces(client.get(f"/{URL}").text)[0] for _ in range(6)}
    assert len(seen) == 6


def test_cached_entry_holds_no_envelope(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory(INJECTION_ENVELOPE="on")
    body = client.get(f"/{URL}").text
    entry = next(iter(main._cache.values()))
    assert "untrusted-web-content" not in entry["content"]
    assert _nonces(body)[0] not in entry["content"] + entry["frontmatter"]
    assert entry["envelope"] is True
    assert entry["frontmatter"].startswith("---\n")


def test_miss_body_shape_is_frontmatter_envelope_body(app_factory, mock_origin):
    """Byte layout of a MISS is unchanged apart from the nonce."""
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory(INJECTION_ENVELOPE="on")
    body = client.get(f"/{URL}").text
    entry = next(iter(main._cache.values()))
    nonce = _nonces(body)[0]
    assert body == (entry["frontmatter"] + main.inj.wrap_envelope(entry["content"], nonce))


def test_trusted_hit_stays_unenveloped(app_factory, mock_origin):
    mock_origin.get("https://trusted.io/x").mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io", INJECTION_ENVELOPE="on")
    hdr = {"X-Original-URL": "https://trusted.io/x"}
    first, second = client.get("/", headers=hdr), client.get("/", headers=hdr)
    assert second.headers["X-Cache"] == "HIT"
    assert first.text == second.text
    assert "untrusted-web-content" not in second.text


def test_envelope_off_hit_is_byte_identical(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_ENVELOPE="off")
    first, second = client.get(f"/{URL}"), client.get(f"/{URL}")
    assert second.headers["X-Cache"] == "HIT"
    assert first.content == second.content
    assert "untrusted-web-content" not in second.text


def test_cache_bytes_count_frontmatter_and_body(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory(INJECTION_ENVELOPE="on")
    client.get(f"/{URL}")
    entry = next(iter(main._cache.values()))
    expected = len(entry["content"].encode()) + len(entry["frontmatter"].encode())
    assert entry["bytes"] == expected == main._cache_bytes()
