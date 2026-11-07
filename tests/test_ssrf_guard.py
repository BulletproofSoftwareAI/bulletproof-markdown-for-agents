"""SSRF guard: every non-global destination is refused, however it is spelled.

Adversarial review 2026-10-01 (batch C, verified live on two hosts): an
IPv4-mapped IPv6 address is never ``in`` an IPv4 network, so
``http://[::ffff:127.0.0.1]:8090/health`` was fetched from the container's own
loopback (the 415 "Unsupported content type" proved the fetch completed). The
same gap let through 0.0.0.0, ::, CGNAT 100.64.0.0/10 (used by CGNAT-addressed overlay networks),
198.18.0.0/15 and NAT64 / 6to4 wrappers of internal IPv4 addresses.
"""

import asyncio
import ipaddress
import socket

import httpx
import pytest

import app.main as main

BLOCKED = [
    "127.0.0.1",
    "::ffff:127.0.0.1",          # IPv4-mapped loopback (the live bypass)
    "::ffff:169.254.169.254",    # IPv4-mapped cloud metadata
    "::ffff:172.19.0.1",         # IPv4-mapped docker gateway
    "::ffff:10.0.0.5",
    "64:ff9b::7f00:1",           # NAT64 wrapper of 127.0.0.1
    "64:ff9b::a9fe:a9fe",        # NAT64 wrapper of 169.254.169.254
    "2002:7f00:1::",             # 6to4 wrapper of 127.0.0.1
    "0.0.0.0",
    "::",
    "100.64.1.1",                # CGNAT / overlay network
    "198.18.0.1",                # benchmarking range
    "224.0.0.1",                 # multicast
    "ff02::1",                   # IPv6 multicast
    "240.0.0.1",                 # reserved
    "::1",
    "fd00::1",
    "fe80::1",
    "::7f00:1",                  # IPv4-compatible ::/96 (is_global says True)
    "::a9fe:a9fe",
    "::ffff:0:7f00:1",           # SIIT ::ffff:0:0/96
    "fec0::1",                   # site-local
]

ALLOWED = ["93.184.215.14", "8.8.8.8", "2606:4700:4700::1111"]


def _resolve_to(monkeypatch, ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, 0, 0, 0) if family == socket.AF_INET6 else (ip, 0)

    def _resolve(host, *args, **kwargs):
        return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]

    monkeypatch.setattr(socket, "getaddrinfo", _resolve)


@pytest.mark.parametrize("ip", BLOCKED)
def test_is_blocked_address_refuses_non_global(ip):
    assert main.is_blocked_address(ipaddress.ip_address(ip)) is True


@pytest.mark.parametrize("ip", ALLOWED)
def test_is_blocked_address_allows_public(ip):
    assert main.is_blocked_address(ipaddress.ip_address(ip)) is False


@pytest.mark.parametrize("ip", BLOCKED)
def test_validate_url_refuses_hostname_resolving_to_non_global(monkeypatch, ip):
    _resolve_to(monkeypatch, ip)
    with pytest.raises(ValueError):
        main.validate_url("http://attacker.example/")


@pytest.mark.parametrize("literal", ["[::ffff:127.0.0.1]", "[::ffff:169.254.169.254]", "0.0.0.0", "[::]"])
def test_validate_url_refuses_literal_addresses(monkeypatch, literal):
    monkeypatch.undo()  # real getaddrinfo: literals resolve to themselves, no DNS
    with pytest.raises(ValueError):
        main.validate_url(f"http://{literal}:8090/health")


@pytest.mark.parametrize("ip", ALLOWED)
def test_validate_url_allows_public(monkeypatch, ip):
    _resolve_to(monkeypatch, ip)
    assert main.validate_url("https://example.com/") == "https://example.com/"


@pytest.mark.parametrize("ip", ["::ffff:127.0.0.1", "100.64.1.1", "0.0.0.0", "64:ff9b::7f00:1"])
def test_transport_refuses_at_connect_time(monkeypatch, ip):
    """DNS can change between validate_url and connect; the transport re-checks."""
    _resolve_to(monkeypatch, ip)
    transport = main.SSRFSafeTransport()
    request = httpx.Request("GET", "http://rebind.example/")
    with pytest.raises(httpx.ConnectError):
        asyncio.run(transport.handle_async_request(request))


def test_md_endpoint_refuses_mapped_loopback(app_factory):
    """End to end: the exact live probe now gets 403, not a fetch."""
    _main, client = app_factory()
    resp = client.get("/md", params={"url": "http://[::ffff:127.0.0.1]:8090/health"})
    assert resp.status_code == 403
