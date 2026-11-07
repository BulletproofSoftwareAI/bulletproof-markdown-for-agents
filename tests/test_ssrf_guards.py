"""Tests for the URL-parsing / SSRF guards in app.main.validate_url.

These tests are network-free: IP-literal URLs are "resolved" by getaddrinfo
without any DNS lookup, and the scheme/hostname checks reject before resolution.

Run:  python -m pytest -q
"""

import socket

import pytest

from app.main import validate_url


# --- scheme validation -------------------------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/file.txt",
        "file:///etc/passwd",
        "gopher://example.com/",
        "javascript:alert(1)",
    ],
)
def test_non_http_schemes_are_blocked(url):
    with pytest.raises(ValueError, match="Blocked scheme"):
        validate_url(url)


def test_missing_hostname_is_rejected():
    with pytest.raises(ValueError, match="No hostname"):
        validate_url("http://")


# --- private / internal address blocking ------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",            # loopback
        "http://127.0.0.1:8080/admin",  # loopback with port/path
        "http://10.0.0.1/",             # RFC1918
        "http://172.16.0.1/",           # RFC1918
        "http://192.168.1.1/",          # RFC1918
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        "http://[::1]/",                # IPv6 loopback
        "http://[fc00::1]/",            # IPv6 private
        "http://[fe80::1]/",            # IPv6 link-local
    ],
)
def test_private_and_internal_ips_are_blocked(url):
    with pytest.raises(ValueError, match="private/internal IP"):
        validate_url(url)


# --- allowed URLs ------------------------------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "http://93.184.216.34/",   # public IPv4 literal (no DNS needed)
        "https://8.8.8.8/page",    # public IPv4 literal, https
    ],
)
def test_public_ip_literals_pass(url):
    assert validate_url(url) == url


def test_unresolvable_hostname_is_rejected(monkeypatch):
    # Hermetic: some resolvers (filtering DNS, captive portals) answer even
    # for the reserved .invalid TLD, so the NXDOMAIN is simulated.
    def _nxdomain(*args, **kwargs):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", _nxdomain)
    with pytest.raises(ValueError, match="DNS resolution failed"):
        validate_url("http://this-host-does-not-exist.invalid/")
