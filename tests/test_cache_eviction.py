"""B-2 — cache eviction is O(1), byte-accurate, and never pins an oversized entry."""

import time


def _set(main, i, content, trust="untrusted"):
    main._cache_set(f"https://a.tld/{i}", content, "converted", 1, trust, None)


def test_bytes_are_utf8_not_characters(app_factory):
    main, _ = app_factory()
    _set(main, 0, "é" * 10)        # 10 chars, 20 bytes
    _set(main, 1, "\U0001f600" * 5)     # 5 chars, 20 bytes
    assert main._cache_bytes() == 40


def test_multibyte_content_respects_the_byte_cap(app_factory):
    main, _ = app_factory(CACHE_MAX_BYTES="1000")
    for i in range(10):
        _set(main, i, "é" * 300)   # 600 bytes each
    assert main._cache_bytes() <= 1000
    assert len(main._cache) == 1


def test_running_total_matches_contents(app_factory):
    main, _ = app_factory(CACHE_MAX_BYTES="5000", CACHE_MAX_SIZE="7")
    for i in range(50):
        _set(main, i % 13, "x" * (100 + i))
    actual = sum(len(e["content"].encode("utf-8")) for e in main._cache.values())
    assert main._cache_bytes() == actual
    assert len(main._cache) <= 7
    assert actual <= 5000


def test_single_oversized_entry_is_refused(app_factory):
    main, _ = app_factory(CACHE_MAX_BYTES="100")
    _set(main, 0, "x" * 50)
    _set(main, 1, "x" * 101)
    assert len(main._cache) == 1
    assert main._cache_bytes() == 50
    assert main._cache_get("https://a.tld/1", "untrusted", scan_enabled=False) is None


def test_oversized_rewrite_drops_the_stale_entry(app_factory):
    """Refusing the new content must not leave the old content servable."""
    main, _ = app_factory(CACHE_MAX_BYTES="100")
    _set(main, 0, "old")
    _set(main, 0, "x" * 101)
    assert len(main._cache) == 0
    assert main._cache_bytes() == 0


def test_can_evict_down_to_empty_for_a_large_entry(app_factory):
    main, _ = app_factory(CACHE_MAX_BYTES="100")
    for i in range(4):
        _set(main, i, "x" * 25)
    _set(main, 9, "y" * 100)
    assert list(e["content"] for e in main._cache.values()) == ["y" * 100]
    assert main._cache_bytes() == 100


def test_count_bound_evicts_least_recently_used(app_factory):
    main, _ = app_factory(CACHE_MAX_SIZE="3")
    for i in range(3):
        _set(main, i, f"c{i}")
    # Touch entry 0 so entry 1 becomes the least recently used.
    assert main._cache_get("https://a.tld/0", "untrusted", scan_enabled=False)
    _set(main, 3, "c3")
    assert main._cache_get("https://a.tld/1", "untrusted", scan_enabled=False) is None
    for i in (0, 2, 3):
        assert main._cache_get(f"https://a.tld/{i}", "untrusted", scan_enabled=False)


def test_ttl_expiry_releases_bytes(app_factory, monkeypatch):
    main, _ = app_factory(CACHE_TTL="10")
    _set(main, 0, "x" * 40)
    real = time.time
    monkeypatch.setattr(main.time, "time", lambda: real() + 11)
    assert main._cache_get("https://a.tld/0", "untrusted", scan_enabled=False) is None
    assert main._cache_bytes() == 0
    assert len(main._cache) == 0


def test_eviction_is_not_quadratic(app_factory):
    """20k inserts against a tight byte cap: O(n^2) would take minutes."""
    main, _ = app_factory(CACHE_MAX_BYTES="10000", CACHE_MAX_SIZE="100000")
    start = time.perf_counter()
    for i in range(20000):
        _set(main, i, "x" * 10)
    assert time.perf_counter() - start < 5
    assert len(main._cache) == 1000


def test_stats_reports_running_byte_total(app_factory):
    main, client = app_factory()
    _set(main, 0, "é" * 10)
    assert client.get("/stats").json()["cache_bytes"] == 20
