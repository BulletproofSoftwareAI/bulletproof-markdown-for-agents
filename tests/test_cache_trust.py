"""F-C1 / CISO condition 2 — the cache as a trust-laundering hole.

The original key was URL-only, on the reasoning that trust is "stable for
process lifetime". That reasoning is false: trust varies PER REQUEST within
one process. When nginx hits mode 2 for a URL (trusted, cached with no
verdict) and an agent then hits mode 1 for the SAME URL, getting a cache hit on
unscanned content — defeating C1 entirely.

Two independent mitigations, both tested here:
  1. trust classification is part of the cache key
  2. an entry lacking a verdict, read while scanning, is treated as a MISS
"""

from tests.conftest import CLEAN_PAGE, EXFIL_PAGE, HIDDEN_TEXT_INJECTION, html_response

URL = "https://trusted.io/page"


def test_trusted_write_untrusted_read_does_not_serve_unscanned(app_factory, mock_origin):
    """The named regression from CISO condition 2."""
    route = mock_origin.get(URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")

    # Mode 2, trusted: content is cached with no verdict.
    first = client.get("/", headers={"X-Original-URL": URL})
    assert first.status_code == 200
    assert first.headers["X-Injection-Detection"] == "bypassed"

    # Mode 1, untrusted, same URL. Must NOT hit that cache entry.
    second = client.get(f"/{URL}")
    assert second.status_code == 403, "served unscanned content from a trusted write"
    assert second.content == b""
    assert route.call_count == 2, "the untrusted read must re-fetch"


def test_untrusted_write_trusted_read_is_also_partitioned(app_factory, mock_origin):
    """The reverse direction: a defanged/enveloped untrusted body must not be
    served to a trusted caller expecting verbatim content."""
    mock_origin.get(URL).mock(return_value=html_response(EXFIL_PAGE))
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io", INJECTION_ENVELOPE="on")

    untrusted = client.get(f"/{URL}")
    assert "about:blank#mfa-defanged" in untrusted.text

    trusted = client.get("/", headers={"X-Original-URL": URL})
    assert trusted.headers["X-Injection-Detection"] == "bypassed"
    assert "about:blank#mfa-defanged" not in trusted.text
    assert "untrusted-web-content" not in trusted.text


def test_cache_key_includes_trust_classification(app_factory):
    main, _ = app_factory()
    assert main._cache_key(URL, "trusted") != main._cache_key(URL, "untrusted")


def test_entry_without_verdict_is_a_miss_when_scanning(app_factory):
    """Second mitigation, independent of the key partitioning. A legacy entry
    written before this change carries no verdict and must not be served."""
    main, _ = app_factory()
    main._cache_set(URL, "legacy body", "converted", 2, "untrusted", None)
    assert main._cache_get(URL, "untrusted", scan_enabled=True) is None
    assert main._cache_get(URL, "untrusted", scan_enabled=False) is not None


def test_entry_with_verdict_is_served_when_scanning(app_factory):
    main, _ = app_factory()
    verdict = {"band": "clean", "score": 0, "signals": [], "defanged": 0}
    main._cache_set(URL, "body", "converted", 1, "untrusted", verdict)
    assert main._cache_get(URL, "untrusted", scan_enabled=True) is not None


def test_verdict_replayed_on_cache_hit(app_factory, mock_origin):
    """C4: signals silently vanishing on the second request is not acceptable."""
    mock_origin.get("https://a.tld/x").mock(return_value=html_response(EXFIL_PAGE))
    main, client = app_factory()

    first = client.get("/https://a.tld/x")
    assert first.headers["X-Cache"] == "MISS"
    assert first.status_code == 200

    second = client.get("/https://a.tld/x")
    assert second.headers["X-Cache"] == "HIT"
    # OD-14: band-only headers. The replayed verdict now shows as the band
    # (detection header + frontmatter), never as a score or signal names.
    for resp in (first, second):
        assert "X-Injection-Signals" not in resp.headers  # OD-14: band-only headers
        assert "X-Injection-Score" not in resp.headers  # OD-14: band-only headers
        assert resp.headers["X-Injection-Detection"] == "on"  # OD-14: band-only headers
    band = main._cache[next(iter(main._cache))]["verdict"]["band"]
    assert band in ("clean", "annotate")
    assert ("untrusted: true" in first.text) == (band == "annotate")
    assert ("untrusted: true" in second.text) == (band == "annotate")


def test_blocked_content_is_never_cached(app_factory, mock_origin):
    """A cached block is a decision oracle, and expiry must not resurrect
    blocked content (architecture §6)."""
    route = mock_origin.get("https://a.tld/x").mock(
        return_value=html_response(HIDDEN_TEXT_INJECTION)
    )
    main, client = app_factory()

    assert client.get("/https://a.tld/x").status_code == 403
    assert client.get("/https://a.tld/x").status_code == 403
    assert route.call_count == 2, "a block was served from cache"
    assert len(main._cache) == 0


def test_cache_stores_no_page_text_in_the_verdict(app_factory, mock_origin):
    mock_origin.get("https://a.tld/x").mock(return_value=html_response(EXFIL_PAGE))
    main, client = app_factory()
    client.get("/https://a.tld/x")
    entry = next(iter(main._cache.values()))
    verdict = entry["verdict"]
    # A-7 added two booleans; the invariant is that no page text is cached.
    assert set(verdict) == {"band", "score", "signals", "defanged", "truncated", "html_available"}
    assert all(not isinstance(v, str) or v in ("clean", "annotate", "block") for v in verdict.values())


def test_cache_is_byte_bounded(app_factory):
    """Condition 13: 1000 x 5 MB against a 1 G container limit is an OOM, and
    `restart: unless-stopped` turns that into a flap."""
    main, _ = app_factory(CACHE_MAX_BYTES="5000")
    for i in range(20):
        main._cache_set(f"https://a.tld/{i}", "x" * 1000, "converted", 1, "untrusted", None)
    assert main._cache_bytes() <= 5000
    assert len(main._cache) < 20


def test_cache_hit_replay_is_gated_on_detection_flag(app_factory, mock_origin):
    """D3: gating the replay on INJECTION_DETECTION makes the guarantee
    structural rather than dependent on _cache being wiped at restart."""
    mock_origin.get("https://a.tld/x").mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory(INJECTION_DETECTION="off")
    client.get("/https://a.tld/x")
    resp = client.get("/https://a.tld/x")
    assert resp.headers["X-Cache"] == "HIT"
    assert "X-Injection-Detection" not in resp.headers
    assert "X-Injection-Signals" not in resp.headers
