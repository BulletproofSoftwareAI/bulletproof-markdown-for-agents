"""Completeness 2026-10-04 cv-api-001 / cv-rte-001.

cv-api-001: /md?url=<target> fetched <target>?url=<target>, because
build_origin_url re-appended the incoming query string, which for /md is the
``url=`` parameter itself. A target with its own query got a second '?' that
corrupted its last value (q=foo became q=foo?url=...).

cv-rte-001: HEAD /health and HEAD /stats fell through to the catch-all proxy
route and returned 502.
"""

from urllib.parse import quote

import pytest

from tests.conftest import CLEAN_PAGE, html_response


@pytest.mark.parametrize("target", [
    "https://a.tld/x",
    "https://a.tld/search?q=foo",
    "https://a.tld/search?q=foo&lang=en",
])
def test_md_query_fetches_exactly_the_url_parameter(app_factory, mock_origin, target):
    route = mock_origin.get(url__startswith="https://a.tld/").mock(
        return_value=html_response(CLEAN_PAGE))
    _, client = app_factory()
    resp = client.get(f"/md?url={quote(target, safe='')}")
    assert resp.status_code == 200
    assert route.called
    assert str(route.calls.last.request.url) == target


def test_path_style_still_carries_the_target_query(app_factory, mock_origin):
    route = mock_origin.get(url__startswith="https://a.tld/").mock(
        return_value=html_response(CLEAN_PAGE))
    _, client = app_factory()
    resp = client.get("/https://a.tld/search?q=foo")
    assert resp.status_code == 200
    assert str(route.calls.last.request.url) == "https://a.tld/search?q=foo"


@pytest.mark.parametrize("path", ["/health", "/stats"])
def test_head_on_status_endpoints_is_200(app_factory, path):
    _, client = app_factory()
    assert client.head(path).status_code == 200
    assert client.get(path).status_code == 200
