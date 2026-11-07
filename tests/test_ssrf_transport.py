"""SSRF regression parity: every case the July repo guard covered, run against
the stricter live guard (``is_blocked_address`` + ``PinnedDNSBackend``).

The July repo pinned the validated address by rewriting the request URL inside
``SSRFSafeTransport`` and checked ranges with ``_blocked_ip``. The live service
replaced both: the network backend resolves ONCE, refuses the connection if any
answer is non-global, and dials only validated addresses, while TLS SNI and the
Host header keep the hostname. ``is_blocked_address`` refuses anything not
``is_global`` and unwraps IPv4-mapped, 6to4 and NAT64 forms, so it covers the
repo's explicit list (0.0.0.0/8, 100.64.0.0/10, ...) and more.

These tests keep the repo's cases (CodeQL py/full-ssrf dismissals cite this
defence) and add the end-to-end checks: 127.0.0.1, 169.254.169.254, file://,
RFC 1918 targets and redirects to any of them are refused before a dial.

Run:  python -m pytest -q tests/test_ssrf_transport.py
"""

import asyncio
import ipaddress
import socket

import httpcore
import httpx
import pytest

import app.main as main

PUBLIC = "93.184.216.34"


def _addrinfo(ip):
    """Shape a getaddrinfo() answer for *ip* the way socket returns one."""
    if ipaddress.ip_address(ip).version == 6:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, 0, 0, 0))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]


class _Recorder(httpcore.AsyncNetworkBackend):
    """Inner backend that records each dial instead of opening a socket."""

    def __init__(self):
        self.connects = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        self.connects.append((host, port))
        raise httpcore.ConnectError("recorder: no real sockets in tests")

    async def sleep(self, seconds):
        pass


# --- range coverage: the repo's _blocked_ip list, against the live guard ----

REPO_BLOCKED = [
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",       # cloud metadata
    "0.0.0.0",               # reaches localhost on Linux
    "100.64.0.1",            # CGNAT / overlay meshes
    "198.18.0.1",
    "224.0.0.1",
    "240.0.0.1",
    "::1",
    "fc00::1",
    "fe80::1",
    "::ffff:127.0.0.1",      # IPv4-mapped loopback must be unwrapped first
    "::ffff:169.254.169.254",
]


@pytest.mark.parametrize("addr", REPO_BLOCKED)
def test_live_guard_blocks_every_repo_blocked_address(addr):
    assert main.is_blocked_address(ipaddress.ip_address(addr)) is True


@pytest.mark.parametrize("addr", ["8.8.8.8", "1.1.1.1", "2606:4700::1111"])
def test_live_guard_allows_public(addr):
    assert main.is_blocked_address(ipaddress.ip_address(addr)) is False


# --- connect-time behaviour (the repo's transport tests, live mechanism) -----

def test_backend_dials_only_the_validated_ip(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: _addrinfo(PUBLIC))
    inner = _Recorder()
    with pytest.raises(httpcore.ConnectError, match="recorder"):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("example.com", 443))
    # The socket layer is handed the literal validated address — nothing left
    # to re-resolve.
    assert inner.connects == [(PUBLIC, 443)]


@pytest.mark.parametrize("ip", ["169.254.169.254", "127.0.0.1", "10.1.2.3", "192.168.0.10"])
def test_backend_blocks_internal_answer_at_connect_time(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: _addrinfo(ip))
    inner = _Recorder()
    with pytest.raises(httpcore.ConnectError, match="SSRF blocked"):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("rebind.attacker.test", 80))
    assert inner.connects == []


def test_backend_rejects_rebinding_second_answer(monkeypatch):
    """A public answer alongside a private one must not be dialled."""
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: _addrinfo(PUBLIC) + _addrinfo("127.0.0.1"))
    inner = _Recorder()
    with pytest.raises(httpcore.ConnectError, match="SSRF blocked"):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("rebind.attacker.test", 80))
    assert inner.connects == []


def test_backend_raises_on_dns_failure(monkeypatch):
    def boom(*a, **k):
        raise socket.gaierror("nope")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    inner = _Recorder()
    with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("nxdomain.test", 80))
    assert inner.connects == []


def test_transport_through_httpx_refuses_metadata_ip(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: _addrinfo("169.254.169.254"))
    inner = _Recorder()
    transport = main.SSRFSafeTransport(network_backend=main.PinnedDNSBackend(inner=inner))

    async def _go():
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get("http://metadata.attacker.test/latest/meta-data/")

    with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
        asyncio.run(_go())
    assert inner.connects == []


# --- end to end through the service ----------------------------------------

@pytest.mark.parametrize("target", [
    "http://127.0.0.1/",
    "http://127.0.0.1:8090/health",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/",
    "http://192.168.1.1/",
    "http://[::1]/",
])
def test_service_refuses_internal_targets(app_factory, target):
    _main, client = app_factory()
    for path in (f"/{target}", f"/md?url={target}"):
        resp = client.get(path)
        assert resp.status_code in (400, 403), (path, resp.status_code)
        assert resp.headers.get("x-markdown-source") is None


@pytest.mark.parametrize("target", ["file:///etc/passwd", "ftp://example.com/x", "gopher://example.com/"])
def test_service_refuses_non_http_schemes(app_factory, target):
    _main, client = app_factory()
    resp = client.get(f"/md?url={target}")
    assert resp.status_code in (400, 403)
    assert "root:" not in resp.text


class _ScriptedNetwork(httpcore.AsyncNetworkBackend):
    """Serves canned HTTP/1.1 responses by dialled IP and records each dial."""

    def __init__(self, by_ip):
        self.by_ip = by_ip
        self.dialled = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        self.dialled.append(host)
        return _CannedStream(self.by_ip[host])

    async def sleep(self, seconds):
        pass


class _CannedStream(httpcore.AsyncNetworkStream):
    def __init__(self, payload):
        self._payload = payload

    async def read(self, max_bytes, timeout=None):
        chunk, self._payload = self._payload[:max_bytes], self._payload[max_bytes:]
        return chunk

    async def write(self, buffer, timeout=None):
        pass

    async def aclose(self):
        pass

    def get_extra_info(self, info):
        return None


@pytest.mark.parametrize("location", [
    "http://127.0.0.1/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.7/",
    "http://internal.example/",
])
def test_html_redirect_to_internal_address_is_never_dialled(app_factory, monkeypatch, location):
    dns = {"public.example": PUBLIC, "internal.example": "10.0.0.7"}

    def _resolve(host, *args, **kwargs):
        try:
            ipaddress.ip_address(host)
            return _addrinfo(host)
        except ValueError:
            pass
        if host not in dns:
            raise socket.gaierror("unknown host")
        return _addrinfo(dns[host])

    redirect = (f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n"
                "Content-Length: 0\r\n\r\n").encode()
    network = _ScriptedNetwork({PUBLIC: redirect})
    monkeypatch.setattr(socket, "getaddrinfo", _resolve)
    monkeypatch.setattr(httpcore, "AnyIOBackend", lambda: network)
    _main, client = app_factory(PLAYWRIGHT_ENABLED="false")
    resp = client.get("/http://public.example/start")
    assert resp.status_code == 502
    assert network.dialled == [PUBLIC]  # the internal hop was refused before any dial
