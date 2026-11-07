"""B-1 — DNS-rebinding TOCTOU.

The transport used to resolve-and-check, then let httpcore resolve the name a
second time and connect to whatever that answer was. A rebinding resolver
(public on the first query, loopback on the next) defeated it. The connection
must be pinned to the address that was validated, with one resolution per
connection.
"""

import asyncio
import socket

import httpcore
import httpx
import pytest

import app.main as main

PUBLIC_A = "93.184.216.34"
PUBLIC_B = "93.184.216.35"


class _FakeStream(httpcore.AsyncNetworkStream):
    """Serves one canned HTTP/1.1 response and records TLS parameters."""

    def __init__(self, record):
        self._record = record
        self._sent = bytearray()
        self._response = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 2\r\n\r\nok"
        )

    async def read(self, max_bytes, timeout=None):
        chunk, self._response = self._response[:max_bytes], self._response[max_bytes:]
        return chunk

    async def write(self, buffer, timeout=None):
        self._sent.extend(buffer)
        self._record["sent"] = bytes(self._sent)

    async def aclose(self):
        pass

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        self._record["server_hostname"] = server_hostname
        return self

    def get_extra_info(self, info):
        return None


class _RecordingInner(httpcore.AsyncNetworkBackend):
    """Stands in for AnyIOBackend: records the address it is asked to dial."""

    def __init__(self):
        self.connects = []
        self.record = {}

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        self.connects.append((host, port))
        return _FakeStream(self.record)

    async def sleep(self, seconds):
        pass


def _install_resolver(monkeypatch, answers):
    """Each call to getaddrinfo pops the next answer list (last one repeats)."""
    calls = []

    def _resolve(host, *args, **kwargs):
        calls.append(host)
        ips = answers[min(len(calls) - 1, len(answers) - 1)]
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET,
                 socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]

    monkeypatch.setattr(socket, "getaddrinfo", _resolve)
    return calls


def test_rebinding_resolver_never_reaches_loopback(monkeypatch):
    calls = _install_resolver(monkeypatch, [[PUBLIC_A], ["127.0.0.1"]])
    inner = _RecordingInner()
    backend = main.PinnedDNSBackend(inner=inner)

    asyncio.run(backend.connect_tcp("rebind.example", 443, timeout=5))
    assert inner.connects == [(PUBLIC_A, 443)]   # dialled the validated IP
    assert calls == ["rebind.example"]           # exactly one resolution

    # The next connection resolves afresh, sees loopback and is refused
    # without the inner backend ever being asked to dial.
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(backend.connect_tcp("rebind.example", 443, timeout=5))
    assert inner.connects == [(PUBLIC_A, 443)]
    assert len(calls) == 2


def test_connect_target_is_first_validated_address(monkeypatch):
    _install_resolver(monkeypatch, [[PUBLIC_A, PUBLIC_B]])
    inner = _RecordingInner()
    asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("multi.example", 80))
    assert inner.connects == [(PUBLIC_A, 80)]


@pytest.mark.parametrize("bad", ["127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254", "10.0.0.1"])
def test_any_blocked_result_refuses_the_whole_connection(monkeypatch, bad):
    """All-results-must-pass: a public first answer does not excuse a bad one."""
    _install_resolver(monkeypatch, [[PUBLIC_A, bad]])
    inner = _RecordingInner()
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("mixed.example", 80))
    assert inner.connects == []


def test_resolution_failure_is_a_connect_error(monkeypatch):
    def _fail(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    inner = _RecordingInner()
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("nx.example", 80))
    assert inner.connects == []


def test_ip_literal_is_checked_without_dns(monkeypatch):
    calls = _install_resolver(monkeypatch, [["127.0.0.1"]])
    inner = _RecordingInner()
    asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp(PUBLIC_A, 80))
    assert inner.connects == [(PUBLIC_A, 80)]
    assert calls == []
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("127.0.0.1", 80))


def test_transport_pins_ip_but_keeps_hostname_for_sni_and_host(monkeypatch):
    """Through the real httpx transport + httpcore pool: the socket goes to the
    validated IP, while TLS SNI and the Host header still carry the name."""
    calls = _install_resolver(monkeypatch, [[PUBLIC_A], ["127.0.0.1"]])
    inner = _RecordingInner()
    transport = main.SSRFSafeTransport(network_backend=main.PinnedDNSBackend(inner=inner))

    async def _go():
        async with httpx.AsyncClient(transport=transport) as client:
            return await client.get("https://site.example/page")

    resp = asyncio.run(_go())
    assert resp.status_code == 200
    assert inner.connects == [(PUBLIC_A, 443)]
    assert calls == ["site.example"]
    assert inner.record["server_hostname"] == "site.example"
    assert b"Host: site.example\r\n" in inner.record["sent"]


def test_shared_client_uses_the_pinning_backend(app_factory):
    main_mod, _client = app_factory()
    transport = main_mod._http_client._transport
    assert isinstance(transport, main_mod.SSRFSafeTransport)
    assert isinstance(transport._pool._network_backend, main_mod.PinnedDNSBackend)
    assert transport._pool._max_connections == 50


# --------------------------------------------------------------------------
# W4 follow-up: try every validated address, not only the first.
# --------------------------------------------------------------------------

class _FailingInner(_RecordingInner):
    """Refuses to connect to the addresses in ``dead``; records every attempt."""

    def __init__(self, dead):
        super().__init__()
        self.dead = set(dead)

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        self.connects.append((host, port))
        if host in self.dead:
            raise httpcore.ConnectError(f"refused {host}")
        return _FakeStream(self.record)


def test_dead_first_address_falls_through_to_the_next(monkeypatch):
    _install_resolver(monkeypatch, [[PUBLIC_A, PUBLIC_B]])
    inner = _FailingInner(dead=[PUBLIC_A])
    stream = asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("multi.example", 80))
    assert isinstance(stream, _FakeStream)
    assert inner.connects == [(PUBLIC_A, 80), (PUBLIC_B, 80)]


def test_all_addresses_dead_raises_the_last_connect_error(monkeypatch):
    _install_resolver(monkeypatch, [[PUBLIC_A, PUBLIC_B]])
    inner = _FailingInner(dead=[PUBLIC_A, PUBLIC_B])
    with pytest.raises(httpcore.ConnectError, match=PUBLIC_B.replace(".", r"\.")):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("multi.example", 80))
    assert inner.connects == [(PUBLIC_A, 80), (PUBLIC_B, 80)]


def test_os_error_on_one_address_also_falls_through(monkeypatch):
    _install_resolver(monkeypatch, [[PUBLIC_A, PUBLIC_B]])

    class _OSErrInner(_RecordingInner):
        async def connect_tcp(self, host, port, **kwargs):
            self.connects.append((host, port))
            if host == PUBLIC_A:
                raise OSError("network unreachable")
            return _FakeStream(self.record)

    inner = _OSErrInner()
    asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("multi.example", 80))
    assert inner.connects == [(PUBLIC_A, 80), (PUBLIC_B, 80)]


def test_blocked_later_answer_refuses_before_any_dial_even_with_fallback(monkeypatch):
    """Fallback must not weaken all-results-must-pass: a bad THIRD answer
    still refuses the connection before the first is dialled."""
    _install_resolver(monkeypatch, [[PUBLIC_A, PUBLIC_B, "127.0.0.1"]])
    inner = _FailingInner(dead=[PUBLIC_A])
    with pytest.raises(httpcore.ConnectError, match="SSRF blocked"):
        asyncio.run(main.PinnedDNSBackend(inner=inner).connect_tcp("mixed.example", 80))
    assert inner.connects == []
