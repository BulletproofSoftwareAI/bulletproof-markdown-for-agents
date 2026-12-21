"""
Markdown for Agents - Self-hosted HTML-to-Markdown proxy and content negotiation service.

Three modes:
  1. URL-path proxy:  GET http://localhost:8090/https://example.com/page
                      Agent sends target URL as the path. Proxy tries native markdown
                      first (Accept: text/markdown), falls back to HTML conversion.
  2. Header proxy:    Pass X-Original-URL header with the full URL to fetch.
  3. Sidecar:         ORIGIN_BACKEND env var points to the origin app (e.g. https://origin.example.com).
                      It must have a public address: the SSRF guard refuses private and
                      loopback backends (403), including compose service names.

For modes 2 and 3, always fetches HTML and converts (nginx content negotiation path).
For mode 1, tries native markdown first, then converts HTML as fallback.

Conversion pipeline:
  1. Native markdown (Accept: text/markdown) — if origin supports it
  2. trafilatura on static HTML — fast, handles most content sites
  3. Playwright render + trafilatura — fallback for SPAs/JS-heavy pages
"""

import os
import re
import logging
import asyncio
import functools
import ipaddress
import math
import socket
import sys
import time
import zlib
from collections import OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import replace
from urllib.parse import unquote, urlparse

import hashlib
import threading

import anyio
import anyio.to_thread
import httpcore
import httpx
import trafilatura
from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse, JSONResponse

# The container flattens app/ to /app and runs `uvicorn main:app`, so the
# modules are top-level there. Under pytest the repo root is on sys.path and
# they are the `app` package. Support both rather than mutating sys.path.
try:  # pragma: no cover - container layout
    import injection as inj
except ImportError:  # pragma: no cover - repo layout
    from app import injection as inj
# Document policy and the conversion-process runner. Deliberately does NOT
# import markitdown: the parent never loads it (spec HL-1, REQ-MID-007).
try:  # pragma: no cover - container layout
    import documents
except ImportError:  # pragma: no cover - repo layout
    from app import documents
try:  # pragma: no cover - container layout
    from version import __version__
except ImportError:  # pragma: no cover - repo layout
    from app.version import __version__
try:  # pragma: no cover - container layout
    import health_v1
except ImportError:  # pragma: no cover - repo layout
    from app import health_v1


# --- G1 FIX: SSRF-safe transport that re-validates DNS at connect time ---
class PinnedDNSBackend(httpcore.AsyncNetworkBackend):
    """Resolve ONCE, validate every address, connect to the validated IP.

    Adversarial review B-1: checking getaddrinfo and then letting httpcore
    resolve the name again is a DNS-rebinding TOCTOU — the second answer is
    the one connected to. Here the single resolution is the one connected to.
    TLS SNI and the Host header still carry the hostname: httpcore's
    AsyncHTTPConnection passes server_hostname from the request origin, not
    from the address handed back by connect_tcp.
    """

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None):
        self._inner = inner if inner is not None else httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        # socket.getaddrinfo runs in a worker thread so it neither blocks the
        # event loop nor bypasses a patched socket.getaddrinfo (test fixtures).
        try:
            with anyio.fail_after(timeout):
                addrs = await anyio.to_thread.run_sync(
                    _resolved_addresses, host, abandon_on_cancel=True
                )
        except TimeoutError:
            raise httpcore.ConnectTimeout(f"DNS resolution timed out for {host}")
        except socket.gaierror:
            raise httpcore.ConnectError(f"DNS resolution failed for {host}")
        if not addrs:
            raise httpcore.ConnectError(f"DNS resolution failed for {host}")
        for addr in addrs:
            if is_blocked_address(addr):
                raise httpcore.ConnectError(
                    f"SSRF blocked: {host} resolved to internal IP {addr}"
                )
        # Every address passed the check above before ANY is dialled; try
        # them in resolver order so one dead address does not fail the fetch.
        last_exc: Exception | None = None
        for addr in addrs:
            try:
                return await self._inner.connect_tcp(
                    str(addr), port, timeout=timeout,
                    local_address=local_address, socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                last_exc = exc
        raise last_exc

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class SSRFSafeTransport(httpx.AsyncHTTPTransport):
    """Prevents DNS rebinding by pinning each connection to a validated IP."""

    def __init__(self, verify=True, *, trust_env: bool = True,
                 limits: httpx.Limits = httpx.Limits(max_connections=100,
                                                     max_keepalive_connections=20),
                 retries: int = 0,
                 network_backend: httpcore.AsyncNetworkBackend | None = None):
        super().__init__(verify=verify, trust_env=trust_env, limits=limits, retries=retries)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify, trust_env=trust_env),
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            retries=retries,
            network_backend=network_backend or PinnedDNSBackend(),
        )


class _RedactUrlsInRecord(logging.Filter):
    """On every handler this module creates: request targets among the
    arguments (``_redact_target_args``) and a URL anywhere in the message or
    in an exception's text are cut to the ``inj.redact_url`` form
    (scheme://host[:port]/path, the query as ``?[redacted]``, never
    userinfo). Each log site already logs that form; this catches an
    exception message or a log site nobody thought of. If redaction itself
    fails, the record is withheld rather than written as it was."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.name.startswith("uvicorn"):
                _redact_target_args(record)
            message = record.getMessage()
            redacted = inj.redact_urls_in_text(message)
            # uvicorn's AccessFormatter unpacks the access line's args, so
            # those keep their shape (their target is already redacted).
            if redacted != message and record.name != "uvicorn.access":
                record.msg, record.args = redacted, None
            if record.exc_info and not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            if record.exc_text:
                record.exc_text = inj.redact_urls_in_text(record.exc_text)
            if record.stack_info:
                record.stack_info = inj.redact_urls_in_text(record.stack_info)
        except Exception:
            _withhold(record)
            record.exc_info = record.exc_text = record.stack_info = None
        return True


class _RedactRequestTargets(logging.Filter):
    """On the uvicorn loggers themselves, so it covers whatever handlers
    uvicorn was given. uvicorn passes the request target, query string
    included and its path percent-quoted, as an argument: the access line
    ``'%s - "%s %s HTTP/%s" %d'``; on ``uvicorn.error`` the WebSocket
    handshake lines ``'%s - "WebSocket %s" ...'``; and at TRACE, on
    ``uvicorn.asgi``, the whole ASGI scope (path, query string, headers).
    Here the target carries the page URL (``/md?url=<page URL>``,
    ``/<page URL>?<query>``)."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            _redact_target_args(record)
        except Exception:
            _withhold(record)
        return True


def _withhold(record: logging.LogRecord) -> None:
    """Replace a record that could not be redacted. uvicorn's AccessFormatter
    unpacks five arguments, so an access record keeps that shape."""
    if record.name == "uvicorn.access":
        record.msg = '%s - "%s %s HTTP/%s" %d'
        record.args = ("-", "-", "[withheld: URL redaction failed]", "-", 0)
    else:
        record.msg, record.args = "log record withheld: URL redaction failed", None
    record.exc_info = record.exc_text = record.stack_info = None


# Set on a record once its targets are redacted: the logger filter and the
# handler filter both see uvicorn's records, and a second pass would decode
# the already-redacted target again.
_TARGETS_DONE = "_mfa_targets_redacted"


def _redact_target_args(record: logging.LogRecord) -> None:
    """The access line's target (by position, whatever its form: origin-form
    "/..." or absolute-form "http://..."), the WebSocket lines' target, any
    other argument shaped like an origin-form target ("/..."), and an ASGI
    scope (TRACE), which is replaced by its type, method and redacted path."""
    args = record.args
    if getattr(record, _TARGETS_DONE, False) or not isinstance(args, tuple):
        return
    out = list(args)
    access = record.name == "uvicorn.access" and len(out) == 5
    websocket = isinstance(record.msg, str) and '"WebSocket %s"' in record.msg
    for i, arg in enumerate(out):
        if isinstance(arg, dict) and "path" in arg and "type" in arg:
            out[i] = "{type: %s, method: %s, path: %s}" % (
                arg.get("type"), arg.get("method", "-"),
                _redact_request_target(str(arg.get("path", ""))
                                       + ("?x" if arg.get("query_string") else "")))
        elif isinstance(arg, str) and (
                arg.startswith("/") or (access and i == 2) or (websocket and i == 1)):
            out[i] = _redact_request_target(arg)
    record.args = tuple(out)
    setattr(record, _TARGETS_DONE, True)


_EMBEDDED_URL = re.compile(r"https?://", re.IGNORECASE)
# Any "scheme:/" in a request target, single slash included (a proxy that
# merges slashes); the scheme is capped, so the scan stays linear.
_SCHEME_IN_TARGET = re.compile(
    r"(?i)(?<![a-z0-9+.\-])([a-z][a-z0-9+.\-]{0,31})(?::|%3a)/")
# "scheme://user:password@" anywhere in a decoded target, e.g. a page URL
# nested in the path of an absolute-form request target.
# One slash or an encoded colon too: a slash-merging proxy turns
# "/https://u:p@h" into "/https:/u:p@h", and a double-encoded target keeps
# "%3A" after one decode.
_USERINFO_AFTER_SCHEME = re.compile(
    r"(?i)([a-z0-9+.\-]{1,32}(?::|%3a)/{1,2})[^/?#\s]*@")  # through the last "@"


def _redact_request_target(target: str) -> str:
    """A request target as logged: decoded once (uvicorn percent-quotes the
    path, and a decoded "?" is where the fetched URL's query starts in path,
    forwarded and sidecar modes), the first page URL in it cut to the
    ``inj.redact_url`` form (found anywhere, so a root_path prefix or an
    absolute-form target does not hide it), never a "scheme://userinfo@",
    and any query, encoded or not, as ``?[redacted]``."""
    path, _, query = target.partition("?")
    full = unquote(path)
    # The first "?", encoded or not, ends what is logged: everything after it
    # is the fetched URL's query, URL-shaped or not.
    decoded, _, decoded_query = full.partition("?")
    head = decoded.partition("#")[0]
    if "@" in full:
        # An "@" anywhere in the decoded target (path, query or fragment).
        # uvicorn has already decoded any %2F, %3F or %23, so a password
        # holding one ("user:ab%2Fcd@host") cannot be told from an "@" in
        # the path: the access line keeps only what precedes the first
        # "scheme:/" (when that holds no "@") and the scheme, else nothing.
        # The app's own lines name the host ("Fetching host="). Decided
        # before any userinfo is stripped, so nothing inside a password can
        # steer it.
        page_at = _SCHEME_IN_TARGET.search(head)
        if page_at and "@" not in head[:page_at.start()]:
            prefix = head[:page_at.start()]
            logged = ((inj.redact_url(prefix) if prefix else "")
                      + page_at.group(1).lower() + "://[redacted]")
        else:
            logged = "/[redacted]"
        return logged + (inj.REDACTED_QUERY if query or decoded_query else "")
    # Userinfo goes before anything is cut to length, so a cut cannot split it.
    decoded = _USERINFO_AFTER_SCHEME.sub(r"\1", head)
    found = _EMBEDDED_URL.search(decoded)
    start = found.start() if found else 0
    prefix, page = decoded[:start], decoded[start:]
    logged = (inj.redact_url(prefix) if prefix else "") + inj.redact_url(page)
    logged = _USERINFO_AFTER_SCHEME.sub(r"\1", logged)
    return logged + (inj.REDACTED_QUERY if query or decoded_query else "")


def _split_streams(logger: logging.Logger, formatter: logging.Formatter) -> None:
    """Route a logger's records by level: ERROR and above to stderr, the rest
    to stdout. The journald log driver maps stderr to PRIORITY 3 (err) and
    stdout to 6 (info), so routine lines (httpx requests, uvicorn startup)
    must not land on stderr or every fetch would log at err (OD-16)."""
    out = logging.StreamHandler(sys.stdout)
    out.addFilter(lambda record: record.levelno < logging.ERROR)
    out.addFilter(_RedactUrlsInRecord())
    out.setFormatter(formatter)
    err = logging.StreamHandler(sys.stderr)
    err.setLevel(logging.ERROR)
    err.addFilter(_RedactUrlsInRecord())
    err.setFormatter(formatter)
    for handler in list(logger.handlers):
        if isinstance(handler, logging.StreamHandler) and handler.stream in (
                sys.stderr, sys.stdout):
            logger.removeHandler(handler)
    logger.addHandler(out)
    logger.addHandler(err)


_split_streams(logging.getLogger(),
               logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
logging.getLogger().setLevel(logging.INFO)
# httpx logs "HTTP Request: GET <full URL>" at INFO for every fetch. Caller
# URLs can carry credentials in the query string, so keep that line out.
logging.getLogger("httpx").setLevel(logging.WARNING)
# uvicorn configures its loggers before importing this module; its "default"
# handler writes INFO to stderr. Keep each handler's formatter, split streams.
for _name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
    _lg = logging.getLogger(_name)
    _fmt = next((h.formatter for h in _lg.handlers if h.formatter), None)
    if _lg.handlers:
        _split_streams(_lg, _fmt or logging.Formatter("%(levelname)s: %(message)s"))
# Replaced rather than added, because the module is reloaded under test.
for _name in ("uvicorn.access", "uvicorn.error", "uvicorn.asgi"):
    _lg = logging.getLogger(_name)
    for _old in [f for f in _lg.filters if type(f).__name__ == "_RedactRequestTargets"]:
        _lg.removeFilter(_old)
    _lg.addFilter(_RedactRequestTargets())
log = logging.getLogger("mfa")


def _log_exc(exc: BaseException, limit: int = 512, url: str | None = None) -> str:
    """An exception's text for a log line. With the URL being fetched, its
    query, fragment and userinfo are first cut out wherever they appear
    verbatim, so a library that quotes the URL as it was given (quotes,
    spaces and all) cannot carry them; then any URL is cut to its
    ``inj.redact_url`` form, and the result percent-encoded and truncated
    (CISO condition 13). The text is cut to 4096 characters first, which
    bounds the scan; the fetched URL's parts are cut out before that, so the
    cut cannot split one."""
    text = str(exc)[:65536]
    if url:
        for secret in _url_secrets(url):
            text = text.replace(secret, "[redacted]")
    return inj.sanitize_log_value(inj.redact_urls_in_text(text[:4096]), limit)


def _url_secrets(url: str) -> list[str]:
    """The parts of ``url`` that are never logged, longest first."""
    head, _, fragment = url.partition("#")
    _, qsep, query = head.partition("?")
    rest = head.split("//", 1)[1] if "//" in head else ""
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    userinfo = authority.rpartition("@")[0]
    parts = [p for p in (query, fragment, userinfo) if p]
    return sorted(parts, key=len, reverse=True)

# --- mfa-injection logger (spec §3.5, CISO condition 13) -----------------
# Emits to stdout with the `mfa-injection[pid]:` prefix. The container uses
# the journald log driver with `tag: mfa-injection`, which gives a
# journald-reading SIEM the same SYSLOG_IDENTIFIER as the original
# `logger -t` design WITHOUT granting
# a hostile-input container write access to the host journal socket.
# OD-16: the journald driver has two priorities, stdout -> 6 (info) and
# stderr -> 3 (err), so ERROR lines (verdict=block and detector failures) go
# to stderr and everything below to stdout.
injection_log = logging.getLogger("mfa-injection")
injection_log.propagate = False
_inj_format = logging.Formatter("mfa-injection[%(process)d]: %(message)s")
_inj_handler = logging.StreamHandler(sys.stdout)
_inj_handler.addFilter(lambda record: record.levelno < logging.ERROR)
_inj_handler.addFilter(_RedactUrlsInRecord())
_inj_handler.setFormatter(_inj_format)
_inj_err_handler = logging.StreamHandler(sys.stderr)
_inj_err_handler.setLevel(logging.ERROR)
_inj_err_handler.addFilter(_RedactUrlsInRecord())
_inj_err_handler.setFormatter(_inj_format)
injection_log.addHandler(_inj_handler)
injection_log.addHandler(_inj_err_handler)
injection_log.setLevel(logging.INFO)

# --- F-C2 (CISO condition 1) ---------------------------------------------
# The pre-existing idiom was `.lower() in ("true", "1", "yes")`. The string
# "on" is NOT in that set, and both the architecture default and the deploy
# env for INJECTION_DETECTION are literally "on" — so the control would have
# shipped SILENTLY DISABLED on both hosts with every test passing.
#
# Truthiness is defined once, here, and used for every boolean env var.
_TRUTHY = ("true", "1", "yes", "on", "enabled")


def env_flag(name: str, default: str) -> bool:
    """Parse a boolean env var. The truthy set deliberately includes "on"."""
    return os.environ.get(name, default).strip().lower() in _TRUTHY


def _positive_float(name: str, default: float) -> float:
    """A float env var that must be finite and > 0. A non-positive or
    infinite timeout is a config error; refusing to start beats a converter
    that can never finish. (``inf`` once passed, and cpu_soft_limit's
    math.ceil(inf) then raised OverflowError: every document got 422.)"""
    value = float(os.environ.get(name, default))
    if not (math.isfinite(value) and value > 0):
        raise ValueError(f"{name} must be a finite number > 0")
    return value


def _positive_int(name: str, default: int) -> int:
    """An integer env var that must be > 0 (e.g. a timeout in milliseconds)."""
    raw = os.environ.get(name, str(default))
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer > 0") from None
    if value <= 0:
        raise ValueError(f"{name} must be an integer > 0")
    return value


ORIGIN_BACKEND = os.environ.get("ORIGIN_BACKEND", "").rstrip("/")
MAX_HTML_BYTES = int(os.environ.get("MAX_HTML_BYTES", 5_000_000))
CONTENT_SIGNAL = os.environ.get("CONTENT_SIGNAL", "ai-train=yes, search=yes, ai-input=yes")
REQUEST_TIMEOUT = _positive_float("REQUEST_TIMEOUT", 15.0)
# Pentest 2026-10-04 F2: REQUEST_TIMEOUT bounds each read, so an origin that
# drips one byte per read never times out and 50 of them fill the pool.
# This bounds the whole fetch (connect, headers and body).
ORIGIN_DEADLINE = _positive_float("ORIGIN_DEADLINE", 30.0)
SSL_CA_BUNDLE = os.environ.get("SSL_CERT_FILE", True)
PLAYWRIGHT_ENABLED = env_flag("PLAYWRIGHT_ENABLED", "false")
PLAYWRIGHT_TIMEOUT = _positive_int("PLAYWRIGHT_TIMEOUT", 20000)
# B-4: byte cap for each request the render path fetches on Chromium's behalf.
PLAYWRIGHT_SUBRESOURCE_MAX_BYTES = int(
    os.environ.get("PLAYWRIGHT_SUBRESOURCE_MAX_BYTES", 2_000_000)
)
# B-7: wall-clock bound on DNS resolution during URL validation.
DNS_RESOLVE_TIMEOUT = _positive_float("DNS_RESOLVE_TIMEOUT", 5.0)
MIN_CONTENT_TOKENS = int(os.environ.get("MIN_CONTENT_TOKENS", 30))

# --- Injection detection configuration (architecture §2.1) ---------------
INJECTION_DETECTION = env_flag("INJECTION_DETECTION", "on")
INJECTION_ENVELOPE = env_flag("INJECTION_ENVELOPE", "on")
INJECTION_TRUSTED_HOSTS = frozenset(
    h.strip().lower()
    for h in os.environ.get("INJECTION_TRUSTED_HOSTS", "").split(",")
    if h.strip()
)
INJECTION_BLOCK_THRESHOLD = int(os.environ.get("INJECTION_BLOCK_THRESHOLD", 70))
def _similarity_threshold(name: str, default: float) -> float:
    """A cosine-similarity threshold: finite and in (0, 1]. Similarity never
    exceeds 1, so inf, nan or anything above 1 silently disabled the
    classifier (``best >= threshold`` could never be true)."""
    value = float(os.environ.get(name, default))
    if not (math.isfinite(value) and 0 < value <= 1):
        raise ValueError(f"{name} must be a finite number in (0, 1]")
    return value


INJECTION_ANNOTATE_THRESHOLD = int(os.environ.get("INJECTION_ANNOTATE_THRESHOLD", 25))
INJECTION_MAX_SCAN_BYTES = int(os.environ.get("INJECTION_MAX_SCAN_BYTES", 1_000_000))
# OD-10: bound the scan in size and in wall-clock time. Documents longer than
# the parse cap are never CommonMark-parsed (fail closed: image openers
# escaped); a scan exceeding the timeout is blocked with a constant header.
INJECTION_PARSE_MAX_CHARS = int(os.environ.get("INJECTION_PARSE_MAX_CHARS", 250_000))
INJECTION_SCAN_TIMEOUT = _positive_float("INJECTION_SCAN_TIMEOUT", 5.0)
INJECTION_CLASSIFIER = env_flag("INJECTION_CLASSIFIER", "off")
INJECTION_CLASSIFIER_TIMEOUT = _positive_float("INJECTION_CLASSIFIER_TIMEOUT", 3.0)
INJECTION_CLASSIFIER_MAX_SPANS = int(os.environ.get("INJECTION_CLASSIFIER_MAX_SPANS", 3))
INJECTION_CLASSIFIER_THRESHOLD = _similarity_threshold("INJECTION_CLASSIFIER_THRESHOLD", 0.72)
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://172.19.0.1:11434")
# B-8: scanning and trafilatura conversion get separate bounded pools. A
# timed-out scan keeps its thread until it finishes on its own; on a shared
# executor those orphans starved ordinary conversions.
INJECTION_SCAN_WORKERS = max(1, int(os.environ.get("INJECTION_SCAN_WORKERS", 4)))
CONVERT_WORKERS = max(1, int(os.environ.get("CONVERT_WORKERS", 4)))



# --- Document conversion (docs/markitdown-spec.md §4.1) -------------------
# Operator kill switch. Switching it OFF is fail-closed (documents get the
# existing 415) and needs no authorisation, unlike INJECTION_DETECTION=off.
DOC_CONVERSION = env_flag("DOC_CONVERSION", "on")
# HL-2: a document is never converted unless it will be scanned.
DOCUMENTS_ENABLED = DOC_CONVERSION and INJECTION_DETECTION
MAX_DOC_BYTES = max(1, int(os.environ.get("MAX_DOC_BYTES", 20_000_000)))
DOC_ZIP_MAX_ENTRIES = max(1, int(os.environ.get("DOC_ZIP_MAX_ENTRIES", 2000)))
DOC_ZIP_MAX_UNCOMPRESSED_BYTES = max(
    1, int(os.environ.get("DOC_ZIP_MAX_UNCOMPRESSED_BYTES", 100_000_000)))
DOC_ZIP_MAX_RATIO = max(1, int(os.environ.get("DOC_ZIP_MAX_RATIO", 100)))
DOC_CONVERT_TIMEOUT = _positive_float("DOC_CONVERT_TIMEOUT", 45.0)
DOC_CONVERT_CONCURRENCY = max(1, int(os.environ.get("DOC_CONVERT_CONCURRENCY", 2)))
DOC_QUEUE_TIMEOUT = _positive_float("DOC_QUEUE_TIMEOUT", 10.0)
DOC_CONVERT_MEMORY_MB = max(64, int(os.environ.get("DOC_CONVERT_MEMORY_MB", 512)))
# OD-MID-1 A: output is capped BELOW the scan's truncation threshold, so the
# `truncated` verdict cannot occur on the document path (spec §4.4).
_DOC_MAX_OUTPUT_CONFIGURED = max(1, int(os.environ.get("DOC_MAX_OUTPUT_BYTES", 2_000_000)))
DOC_MAX_OUTPUT_BYTES = min(_DOC_MAX_OUTPUT_CONFIGURED, 2 * INJECTION_MAX_SCAN_BYTES)
DOC_MAX_OUTPUT_CLAMPED = _DOC_MAX_OUTPUT_CONFIGURED > DOC_MAX_OUTPUT_BYTES

# --- SSRF protection: block private/internal IP ranges ---
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("10.0.0.0/8"),        # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),     # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),    # RFC1918
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local / cloud metadata
    ipaddress.ip_network("::1/128"),           # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),          # IPv6 private
    ipaddress.ip_network("fe80::/10"),         # IPv6 link-local
]

_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")


def is_blocked_address(addr) -> bool:
    """True unless ``addr`` is a globally routable unicast address.

    Adversarial review 2026-10-01: an IPv4-mapped IPv6 address is never ``in``
    an IPv4 network, so ``[::ffff:127.0.0.1]`` passed the list check and was
    fetched live. IPv6 wrappers are unwrapped to the IPv4 they carry, then
    anything not ``is_global`` (0.0.0.0, ::, CGNAT 100.64/10, 198.18/15,
    reserved) or multicast is refused, in addition to the explicit list.
    """
    if addr.version == 6:
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr.sixtofour is not None:
            addr = addr.sixtofour
        elif addr in _NAT64_PREFIX:
            addr = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        elif addr not in _IPV6_GLOBAL_UNICAST:
            # Python's is_global accepts ::/96 (IPv4-compatible),
            # ::ffff:0:0/96 (SIIT) and fec0::/10 (site-local); only real
            # global unicast is fetchable (adversarial review batch B).
            return True
    if not addr.is_global or addr.is_multicast:
        return True
    return any(addr in network for network in _BLOCKED_NETWORKS
               if network.version == addr.version)


def _resolved_addresses(hostname: str) -> list:
    """IP literals are checked as-is; names are resolved (raises gaierror)."""
    try:
        return [ipaddress.ip_address(hostname)]
    except ValueError:
        pass
    infos = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC)
    return [ipaddress.ip_address(info[4][0].split("%", 1)[0]) for info in infos]


def _validated_hostname(url: str) -> str:
    """The static half of validate_url: control chars, scheme, hostname."""
    # W4: a control character (e.g. %0a decoded from ?url=) passes urlparse
    # but makes httpx raise InvalidURL later; refuse it here instead.
    if _CONTROL_CHARS.search(url):
        raise ValueError("Control character in URL")
    try:
        parsed = urlparse(url)
    except ValueError:
        # Constant message: urlparse's quotes the netloc (e.g. a fullwidth
        # "@" that NFKC-normalises to "@"), userinfo included.
        raise ValueError("Malformed URL") from None
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Blocked scheme: {_scheme_name(parsed.scheme)}")
    if not parsed.hostname:
        raise ValueError("No hostname in URL")
    try:
        parsed.port
    except ValueError:
        # Constant message: Python's names the port text, and in
        # "https://user:secret/p" (no "@") that text is the password.
        raise ValueError("Malformed port in URL") from None
    return parsed.hostname


def _check_addresses(addrs: list) -> None:
    for addr in addrs:
        if is_blocked_address(addr):
            raise ValueError(f"Blocked: resolved to private/internal IP {addr}")


def validate_url(url: str) -> str:
    """Validate URL is safe to fetch. Returns the URL or raises ValueError."""
    hostname = _validated_hostname(url)
    # Resolve DNS and check IP
    try:
        _check_addresses(_resolved_addresses(hostname))
    except socket.gaierror:
        raise ValueError(f"DNS resolution failed for {hostname}")
    return url


async def validate_url_async(url: str) -> str:
    """validate_url for async callers (B-7).

    getaddrinfo runs in a worker thread, so a slow nameserver no longer
    stalls the single-worker event loop, and it is bounded by
    DNS_RESOLVE_TIMEOUT — expiry is a validation failure. The thread looks up
    socket.getaddrinfo at call time, so patched resolvers (tests) still apply.
    """
    hostname = _validated_hostname(url)
    try:
        with anyio.fail_after(DNS_RESOLVE_TIMEOUT):
            addrs = await anyio.to_thread.run_sync(
                _resolved_addresses, hostname, abandon_on_cancel=True
            )
    except TimeoutError:
        raise ValueError(f"DNS resolution timed out for {hostname}")
    except socket.gaierror:
        raise ValueError(f"DNS resolution failed for {hostname}")
    _check_addresses(addrs)
    return url


# Playwright browser instance — initialized at startup if enabled
_browser = None


async def _start_browser():
    global _browser
    if not PLAYWRIGHT_ENABLED:
        return
    try:
        from playwright.async_api import async_playwright
        pw = await async_playwright().start()
        _browser = await pw.chromium.launch(
            args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
        )
        log.info("Playwright browser started")
    except Exception as exc:
        log.warning("Playwright unavailable — fallback disabled: %s", exc)


async def _stop_browser():
    global _browser
    if _browser:
        await _browser.close()
        _browser = None
        log.info("Playwright browser stopped")


async def _get_healthy_browser():
    """Return the browser if connected, otherwise restart it."""
    global _browser
    if not PLAYWRIGHT_ENABLED:
        return None
    if _browser:
        try:
            # Browser.contexts is a plain local list and never raises after a crash;
            # is_connected() is Playwright's own connection state.
            if _browser.is_connected():
                return _browser
            raise ConnectionError("browser is not connected")
        except Exception:
            log.warning("Browser disconnected — restarting")
            try:
                await _browser.close()
            except Exception as exc:
                log.debug("Closing disconnected browser failed: %s", exc)
            _browser = None
    await _start_browser()
    return _browser


# Shared httpx client — created during lifespan
_http_client: httpx.AsyncClient | None = None

# B-8: dedicated executors — created and shut down in lifespan.
_scan_executor: ThreadPoolExecutor | None = None
_convert_executor: ThreadPoolExecutor | None = None

# Document conversion bounds — created in lifespan (they bind to its loop).
_doc_semaphore: asyncio.Semaphore | None = None
_doc_admission: "_AdmissionCounter | None" = None
# markitdown spec §4.2 (review "consensus C1"): the OOXML pre-check runs on
# its own small pool, so hostile documents
# cannot occupy the threads HTML conversion depends on.
_zip_executor: ThreadPoolExecutor | None = None
DOC_PRECHECK_WORKERS = 2


def _log_startup_config() -> None:
    """Log the RESOLVED booleans, not the raw strings (CISO condition 1).

    F-C2 was invisible precisely because nothing ever printed the parsed
    value. `INJECTION_DETECTION=on` parsing to False must be impossible to
    miss at boot.

    The trusted hosts are logged as a count and a fingerprint, not by name:
    the names are served on /health (D4-2), and the log only has to show
    whether the list is set and when it changes. The fingerprint is the first
    12 hex digits of SHA-256 over the sorted, comma-joined names, so an
    operator can match it: `printf %s a.example,b.example | sha256sum`.
    """
    trusted_hosts_sha256 = (
        hashlib.sha256(",".join(sorted(INJECTION_TRUSTED_HOSTS)).encode()).hexdigest()[:12]
        if INJECTION_TRUSTED_HOSTS else "-"
    )
    injection_log.info(
        "startup detection=%s envelope=%s classifier=%s trusted_hosts_count=%d "
        "trusted_hosts_sha256=%s block_threshold=%d annotate_threshold=%d",
        "on" if INJECTION_DETECTION else "off",
        "on" if INJECTION_ENVELOPE else "off",
        "on" if INJECTION_CLASSIFIER else "off",
        len(INJECTION_TRUSTED_HOSTS),
        trusted_hosts_sha256,
        INJECTION_BLOCK_THRESHOLD,
        INJECTION_ANNOTATE_THRESHOLD,
    )
    # D4-1: a missing or typo'd INJECTION_TRUSTED_HOSTS breaks a trusted site
    # on a host that relies on it. Make it visible to the SIEM at boot rather than relying on a human
    # noticing a broken site.
    if INJECTION_DETECTION and not INJECTION_TRUSTED_HOSTS:
        injection_log.warning(
            "startup warning=empty_trusted_hosts detection=on "
            "note=all_header_and_forwarded_traffic_will_be_scanned"
        )
    # Spec §4.1: every document setting, resolved, so a parse surprise is as
    # visible at boot as F-C2 should have been.
    injection_log.info(
        "startup documents=%s doc_conversion=%s max_doc_bytes=%d "
        "doc_zip_max_entries=%d doc_zip_max_uncompressed_bytes=%d doc_zip_max_ratio=%d "
        "doc_convert_timeout=%s doc_convert_concurrency=%d doc_queue_timeout=%s "
        "doc_convert_memory_mb=%d doc_max_output_bytes=%d",
        "on" if DOCUMENTS_ENABLED else "off",
        "on" if DOC_CONVERSION else "off",
        MAX_DOC_BYTES, DOC_ZIP_MAX_ENTRIES, DOC_ZIP_MAX_UNCOMPRESSED_BYTES,
        DOC_ZIP_MAX_RATIO, DOC_CONVERT_TIMEOUT, DOC_CONVERT_CONCURRENCY,
        DOC_QUEUE_TIMEOUT, DOC_CONVERT_MEMORY_MB, DOC_MAX_OUTPUT_BYTES,
    )
    if DOC_MAX_OUTPUT_CLAMPED:
        injection_log.warning(
            "startup warning=doc_max_output_clamped configured=%d effective=%d "
            "note=capped_at_2x_injection_max_scan_bytes",
            _DOC_MAX_OUTPUT_CONFIGURED, DOC_MAX_OUTPUT_BYTES,
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _http_client, _scan_executor, _convert_executor
    global _doc_semaphore, _doc_admission, _zip_executor
    _log_startup_config()
    # A2: a same-UID conversion child must not be able to read this
    # process's /proc/<pid>/environ or mem. Fail closed: refusing to start
    # beats running with the parent readable by a compromised parser.
    if documents.make_process_non_dumpable():
        injection_log.info("startup parent_dumpable=0")
    _scan_executor = ThreadPoolExecutor(
        max_workers=INJECTION_SCAN_WORKERS, thread_name_prefix="mfa-scan"
    )
    _convert_executor = ThreadPoolExecutor(
        max_workers=CONVERT_WORKERS, thread_name_prefix="mfa-convert"
    )
    _zip_executor = ThreadPoolExecutor(
        max_workers=DOC_PRECHECK_WORKERS, thread_name_prefix="mfa-zipcheck"
    )
    # Spec §4.1 / REQ-MID-009: at most DOC_CONVERT_CONCURRENCY live workers.
    _doc_semaphore = asyncio.Semaphore(DOC_CONVERT_CONCURRENCY)
    # MID-C2 / REQ-MID-024: at most two more bodies may sit in memory waiting
    # for a worker; the slot is taken BEFORE the body is read.
    _doc_admission = _AdmissionCounter(DOC_CONVERT_CONCURRENCY + 2)
    await _start_browser()
    _http_client = httpx.AsyncClient(
        # The client ignores limits= when a transport is supplied, so the
        # same Limits go to the transport, where they actually take effect.
        transport=SSRFSafeTransport(verify=SSL_CA_BUNDLE,
                                    limits=httpx.Limits(max_connections=50)),
        # Redirects stay ON here: most real sites redirect (http->https,
        # trailing slash, CDN) and disabling it breaks normal browsing.
        # _revalidate_trust() is what stops a redirect laundering trust.
        follow_redirects=True,
        # CISO condition 10: without trust_env=False, HTTP_PROXY / ALL_PROXY
        # in the container environment routes requests through a proxy and
        # bypasses SSRFSafeTransport entirely.
        trust_env=False,
        timeout=REQUEST_TIMEOUT,
        limits=httpx.Limits(max_connections=50),
        verify=SSL_CA_BUNDLE,
    )
    yield
    await _http_client.aclose()
    _http_client = None
    await _stop_browser()
    # wait=False: an orphaned timed-out scan must not hang shutdown.
    _scan_executor.shutdown(wait=False, cancel_futures=True)
    _convert_executor.shutdown(wait=False, cancel_futures=True)
    _zip_executor.shutdown(wait=False, cancel_futures=True)
    _scan_executor = None
    _convert_executor = None
    _zip_executor = None


app = FastAPI(docs_url=None, redoc_url=None, lifespan=lifespan)

# --- Rate limiting ---
_rate_limit: dict[str, list[float]] = defaultdict(list)
RATE_LIMIT_REQUESTS = int(os.environ.get("RATE_LIMIT_REQUESTS", "60"))
RATE_LIMIT_WINDOW = int(os.environ.get("RATE_LIMIT_WINDOW", "60"))
_rate_limit_next_sweep = 0.0


def _sweep_rate_limit(now: float) -> None:
    """Drop every client whose newest request is outside the window.

    Without this each distinct client IP kept a key for the life of the
    process: unbounded growth when the port is reached directly.
    """
    for ip in [ip for ip, stamps in _rate_limit.items()
               if not stamps or now - stamps[-1] >= RATE_LIMIT_WINDOW]:
        del _rate_limit[ip]


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    global _rate_limit_next_sweep
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    if now >= _rate_limit_next_sweep:
        _sweep_rate_limit(now)
        _rate_limit_next_sweep = now + RATE_LIMIT_WINDOW
    # Clean old entries
    _rate_limit[client_ip] = [t for t in _rate_limit[client_ip] if now - t < RATE_LIMIT_WINDOW]
    if len(_rate_limit[client_ip]) >= RATE_LIMIT_REQUESTS:
        return PlainTextResponse("Rate limit exceeded", status_code=429)
    _rate_limit[client_ip].append(now)
    return await call_next(request)


# --- Caching layer ---
CACHE_TTL = int(os.environ.get("CACHE_TTL", "3600"))  # 1 hour default
CACHE_MAX_SIZE = int(os.environ.get("CACHE_MAX_SIZE", "1000"))
CACHE_MAX_BYTES = int(os.environ.get("CACHE_MAX_BYTES", 64_000_000))

# key -> {content, timestamp, source, tokens, verdict, bytes}. Insertion order
# is recency order: the first item is the least recently used (B-2).
_cache: "OrderedDict[str, dict]" = OrderedDict()
_cache_total_bytes = 0  # running UTF-8 byte total of every entry's content
_cache_lock = threading.Lock()

# --- Request statistics ---
_start_time = time.time()
_stats = {
    "total_requests": 0,
    "cache_hits": 0,
    "cache_misses": 0,
    "response_times": [],  # rolling window of last 1000
    "errors": 0,
}
_stats_lock = threading.Lock()
_RESPONSE_TIME_WINDOW = 1000

# --- Injection statistics (architecture §2.9) ----------------------------
_injection_stats = {
    "injection_scanned": 0,
    "injection_blocked": 0,
    "injection_annotated": 0,
    "injection_clean": 0,
    "injection_defanged": 0,
    "injection_truncated": 0,
    "detector_errors": 0,
    "classifier_errors": 0,
}
_injection_signal_counts: dict[str, int] = {}

# --- Document statistics (spec §8.2), guarded by _stats_lock --------------
_doc_stats = {key: 0 for key in documents.STAT_KEYS}
_doc_kind_counts = {kind: 0 for kind in documents.KINDS}


def _record_doc_outcome(outcome) -> None:
    with _stats_lock:
        for key in documents.OUTCOME_COUNTERS[outcome]:
            _doc_stats[key] += 1


def _record_doc_kind(kind: str) -> None:
    with _stats_lock:
        _doc_kind_counts[kind] += 1


_BAND_STAT_KEY = {
    "block": "injection_blocked",
    "annotate": "injection_annotated",
    "clean": "injection_clean",
}

# Last-observed classifier health. Deliberately NOT a probe: /health must not
# make an outbound call on behalf of an unauthenticated caller.
_classifier_state = "off"


def _classifier_status() -> str:
    return _classifier_state if INJECTION_CLASSIFIER else "off"


def _record_injection(verdict) -> None:
    with _stats_lock:
        _injection_stats["injection_scanned"] += 1
        _injection_stats[_BAND_STAT_KEY[verdict.band]] += 1
        _injection_stats["injection_defanged"] += verdict.defanged
        if verdict.truncated:
            _injection_stats["injection_truncated"] += 1
        if "detector_error" in verdict.signals:
            _injection_stats["detector_errors"] += 1
        if "classifier_unavailable" in verdict.signals:
            _injection_stats["classifier_errors"] += 1
        for name in verdict.signals:
            _injection_signal_counts[name] = _injection_signal_counts.get(name, 0) + 1


def _cache_key(url: str, trust_class: str) -> str:
    """Normalize (trust, URL) into a cache key.

    F-C1 / CISO condition 2: trust varies PER REQUEST within one process. On
    a host where nginx hits mode 2 for a trusted site (cached with no verdict),
    an agent then hits mode 1 for the same URL and would get a cache hit on
    unscanned content, defeating C1 entirely. The architecture's "trust is
    stable for process lifetime" reasoning was false. Trust classification is
    therefore part of the key, and the NUL separator keeps it unambiguous.
    """
    return hashlib.sha256(f"{trust_class}\x00{url}".encode()).hexdigest()


def _cache_get(url: str, trust_class: str, *, scan_enabled: bool) -> dict | None:
    """Return cached entry if still valid, else None.

    Second half of condition 2: an entry lacking a verdict, read while
    scanning is enabled, is treated as a MISS and re-fetched. Belt and braces
    on top of the trust-partitioned key — a legacy entry written before this
    change carries no verdict and must not be served to a scanning caller.
    """
    key = _cache_key(url, trust_class)
    with _cache_lock:
        entry = _cache.get(key)
        if entry is None:
            return None
        if time.time() - entry["timestamp"] > CACHE_TTL:
            _cache_pop(key)
            return None
        _cache.move_to_end(key)
    if scan_enabled and entry.get("verdict") is None:
        return None
    return entry


def _cache_bytes() -> int:
    """Running UTF-8 byte total. O(1); callers hold _cache_lock."""
    return _cache_total_bytes


def _cache_pop(key: str) -> None:
    """Remove one entry and its bytes from the running total (lock held)."""
    global _cache_total_bytes
    entry = _cache.pop(key)
    _cache_total_bytes -= entry["bytes"]


def _cache_set(url: str, content: str, source: str, tokens: int,
               trust_class: str, verdict: dict | None = None, *,
               frontmatter: str = "", envelope: bool = False) -> None:
    """Store a response, evicting oldest by count AND by bytes.

    CISO condition 13: 1000 entries x 5 MB against a 1 G container limit is an
    OOM, and `restart: unless-stopped` turns that into a flap.

    B-2: eviction is O(1) per entry (OrderedDict LRU + running byte total),
    sizes are UTF-8 bytes rather than characters, and a single entry larger
    than CACHE_MAX_BYTES is refused instead of being kept forever.

    A-8: ``content`` is the UNWRAPPED body. ``frontmatter`` and the
    ``envelope`` decision are stored beside it so every response — hit or
    miss — is assembled with a fresh nonce by _assemble_body().
    """
    global _cache_total_bytes
    key = _cache_key(url, trust_class)
    size = len(content.encode("utf-8")) + len(frontmatter.encode("utf-8"))
    with _cache_lock:
        if key in _cache:
            _cache_pop(key)
        if size > CACHE_MAX_BYTES:
            return
        while _cache and (len(_cache) >= CACHE_MAX_SIZE
                          or _cache_total_bytes + size > CACHE_MAX_BYTES):
            _cache_pop(next(iter(_cache)))
        _cache[key] = {
            "content": content,
            "frontmatter": frontmatter,
            "envelope": envelope,
            "source": source,
            "tokens": tokens,
            "timestamp": time.time(),
            "verdict": verdict,
            "bytes": size,
        }
        _cache_total_bytes += size


def _assemble_body(frontmatter: str, body: str, envelope: bool) -> str:
    """frontmatter -> envelope -> body (architecture §4), fresh nonce each call.

    A-8: the nonce used to be minted once and stored inside the cached body,
    so every cache HIT replayed it. It is now minted per response.
    """
    if envelope:
        body = inj.wrap_envelope(body, inj.make_nonce())
    return frontmatter + body


def _record_request(response_time_ms: float, cache_hit: bool, error: bool = False) -> None:
    """Record request metrics."""
    with _stats_lock:
        _stats["total_requests"] += 1
        if cache_hit:
            _stats["cache_hits"] += 1
        else:
            _stats["cache_misses"] += 1
        if error:
            _stats["errors"] += 1
        _stats["response_times"].append(response_time_ms)
        if len(_stats["response_times"]) > _RESPONSE_TIME_WINDOW:
            _stats["response_times"] = _stats["response_times"][-_RESPONSE_TIME_WINDOW:]


def estimate_tokens(text: str) -> int:
    """Hybrid token estimator: word-based for prose, character-based for CJK/code."""
    words = len(re.findall(r"\S+", text))
    # CJK characters are roughly 1 token each
    cjk = len(re.findall(r"[\u4e00-\u9fff\u3040-\u309f\u30a0-\u30ff]", text))
    return int((words - cjk) * 0.75 + cjk) if cjk > 0 else int(words * 0.75)


# CISO condition 9: page-claimed frontmatter is attacker-controlled prose and
# is truncated before it enters the document. Truncation belongs to the
# SCANNED path only — applying it unconditionally would change output with
# detection off and break the byte-identity guarantee.
_FRONTMATTER_VALUE_LIMIT = 120


def _sanitize_yaml_value(val: str, limit: int | None = None) -> str:
    """Strip newlines and YAML delimiters to prevent YAML injection in frontmatter.

    D5a widened this by one line: it stripped \\n, \\r and '---' but NOT
    U+2028 / U+2029, which many YAML readers treat as line breaks. That
    widening applies on every path — it is a security fix, not a feature.
    """
    return inj.sanitize_yaml_value(val, limit=limit)


def _yaml_quote(val: str) -> str:
    """Emit ``val`` as a YAML double-quoted scalar (review G-B1).

    Plain scalars broke on ordinary titles: ``Site: Subtitle`` raised a
    ScannerError, ``{x: 1}`` / ``[a, b]`` became a dict / list and
    ``Foo #bar`` lost its tail to a comment. Backslash and double quote are
    escaped; any other character YAML does not accept literally (C0/C1
    controls, DEL, BOM, non-characters) becomes an escape sequence, so the
    scalar always loads back to exactly ``val``.
    """
    out = []
    for ch in val:
        cp = ord(ch)
        if ch == "\\" or ch == '"':
            out.append("\\" + ch)
        elif ch == "\t" or (0x20 <= cp < 0x7F) or (0xA0 <= cp <= 0xD7FF) \
                or (0xE000 <= cp <= 0xFFFD and cp != 0xFEFF) or cp >= 0x10000:
            out.append(ch)
        elif cp <= 0xFF:
            out.append(f"\\x{cp:02x}")
        else:
            out.append(f"\\u{cp:04x}")
    return '"' + "".join(out) + '"'


def extract_frontmatter_parts(html: str | None) -> dict[str, str]:
    """Pull the page-claimed title/description. Guards html=None (condition 9)."""
    if not html:
        return {}
    title_match = re.search(r"<title>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    desc_match = re.search(
        r'<meta\s+name=["\']description["\']\s+content=["\'](.*?)["\']',
        html,
        re.IGNORECASE,
    ) or re.search(
        r'<meta\s+content=["\'](.*?)["\']\s+name=["\']description["\']',
        html,
        re.IGNORECASE,
    )
    out = {}
    if title_match:
        out["title"] = title_match.group(1)
    if desc_match:
        out["description"] = desc_match.group(1)
    return out


def extract_frontmatter(html: str | None) -> str:
    """Legacy shape, used verbatim on the detection-off path (byte identity)."""
    parts = extract_frontmatter_parts(html)
    lines = [f"{k}: {_yaml_quote(_sanitize_yaml_value(v))}" for k, v in parts.items()]
    if lines:
        return "---\n" + "\n".join(lines) + "\n---\n\n"
    return ""


def build_frontmatter(html: str | None, verdict) -> str:
    """Frontmatter with injection keys FIRST (architecture D5a).

    Injection keys land in the same YAML block as attacker-controlled title/
    description. Emitting them first means a duplicate-key attempt smuggled
    through page content cannot precede — and therefore cannot shadow — them.
    `source_url` is deliberately excluded: it is attacker-chosen.
    """
    lines: list[str] = []
    if verdict is not None and verdict.band == "annotate":
        # OD-14: band only — the per-page score and signal names stay in
        # the mfa-injection log line, never in the response.
        lines.append("untrusted: true")
    parts = extract_frontmatter_parts(html)
    if parts:
        # Condition 9: label these as page-claimed. Frontmatter sits OUTSIDE
        # the envelope (it must be at byte 0 to parse as YAML), so it is the
        # one unfenced attacker-controlled surface in the response. Additive
        # marker rather than renaming title:/description:, which existing
        # consumers may read.
        lines.append(f"frontmatter_source: {_yaml_quote('page-claimed')}")
    for key, val in parts.items():
        lines.append(f"{key}: {_yaml_quote(_sanitize_yaml_value(val, _FRONTMATTER_VALUE_LIMIT))}")
    if lines:
        return "---\n" + "\n".join(lines) + "\n---\n\n"
    return ""


def _utf8_len_exceeds(text: str, limit: int) -> bool:
    """Exactly ``len(text.encode("utf-8", "replace")) > limit``, cheaper.

    Every character encodes to 1..4 bytes ("replace" maps a lone surrogate
    to one byte), so the full encode is only needed between the two bounds.
    """
    if len(text) > limit:
        return True
    if len(text) * 4 <= limit:
        return False
    return len(text.encode("utf-8", "replace")) > limit


def _media_type(content_type: str) -> str:
    """The bare media type: parameters dropped, stripped, lower-cased (B-12)."""
    return content_type.split(";", 1)[0].strip().lower()


def convert_html_to_markdown(html: str) -> str | None:
    return trafilatura.extract(
        html,
        output_format="markdown",
        include_links=True,
        include_images=True,
        include_tables=True,
        include_comments=False,
        favor_recall=True,
    )


async def _fetch_origin(client: httpx.AsyncClient, url: str,
                        headers: dict[str, str], *, doc_ok: bool = False,
                        admission: "_DocAdmission | None" = None,
                        ) -> tuple[httpx.Response, bytes | None]:
    """Stream an origin fetch, capping the body at MAX_HTML_BYTES (B-5).

    The body is read only for a 200 whose type some branch can use (HTML or
    exact text/markdown); every other response is closed unread.

    Documents (spec §2.3): with ``doc_ok``, a response that
    ``documents.document_kind`` classifies — the SAME pure function the
    branch in ``convert`` uses — is read under MAX_DOC_BYTES instead. That
    test precedes the HTML substring test, so ``octet-stream; x=text/html``
    on a .pdf path gets the document cap and the magic check.
    """
    try:
        async with asyncio.timeout(ORIGIN_DEADLINE):
            async with client.stream("GET", url, headers=headers) as resp:
                ct = resp.headers.get("content-type", "")
                if resp.status_code != 200:
                    return resp, None
                if doc_ok:
                    kind = documents.document_kind(resp)
                    if kind is not None:
                        return resp, await _read_document(resp, kind, admission)
                if not ("text/html" in ct or _media_type(ct) == "text/markdown"):
                    return resp, None
                return resp, await _read_capped(resp, MAX_HTML_BYTES)
    except TimeoutError:
        if admission is not None:
            admission.release()
        raise httpx.ReadTimeout("origin fetch exceeded ORIGIN_DEADLINE") from None
    except BaseException:
        # Any exceptional exit (incl. one raised while closing the stream
        # after a successful read) gives the admission slot back.
        if admission is not None:
            admission.release()
        raise


class _BodyTooLarge(Exception):
    """A streamed body passed its byte cap; the response was closed early."""


class _UndecodableBody(_BodyTooLarge):
    """Stacked or unsupported Content-Encoding: refused like an oversize body
    (fail closed; answered 413 by every caller of _read_capped)."""


class _DocTooLarge(_BodyTooLarge):
    """A document body passed MAX_DOC_BYTES (413 with the document body).
    ``kind`` is attached by _read_document for the log line."""

    kind: str | None = None


class _DocReadFailed(Exception):
    """The document body could not be decoded: a stacked or unknown
    Content-Encoding (_UndecodableBody) or a corrupt one (httpx.DecodingError).
    Carries the outcome and kind so the answer goes through _doc_error
    (REQ-MID-018: one ``doc`` line and a counter for every document request)."""

    def __init__(self, kind: str, outcome: "documents.DocOutcome"):
        super().__init__()
        self.kind = kind
        self.outcome = outcome


class _DocBusy(Exception):
    """No document admission slot was free; the body was NOT read (MID-C2)."""

    def __init__(self, kind: str):
        super().__init__()
        self.kind = kind


class _AdmissionCounter:
    """MID-C2 admission slots as a plain counter (markitdown spec REQ-MID-024).

    ``try_take`` checks and decrements with no ``await`` in between, so it is
    atomic on the event loop by construction rather than by relying on
    ``asyncio.Semaphore.acquire`` happening not to suspend. Never waits.
    """

    def __init__(self, slots: int):
        self.slots = slots
        self._free = slots

    @property
    def free(self) -> int:
        return self._free

    def try_take(self) -> bool:
        if self._free <= 0:
            return False
        self._free -= 1
        return True

    def give_back(self) -> None:
        if self._free >= self.slots:
            raise RuntimeError("admission slot released more often than taken")
        self._free += 1


class _DocAdmission:
    """One request's hold on an admission slot (MID-C2, REQ-MID-024).

    Taken before the body is read. Released as soon as the worker has
    returned and the body is dropped (A3), and in any case by the single
    ``finally`` in ``convert``, so at most DOC_CONVERT_CONCURRENCY + 2
    document bodies are ever in memory. Acquisition never waits: a full
    house is answered 503 without reading a byte. ``release`` is idempotent.
    """

    def __init__(self, counter: _AdmissionCounter | None):
        self._counter = counter
        self._held = False

    @property
    def held(self) -> bool:
        return self._held

    async def try_acquire(self) -> bool:
        if self._held:
            return True
        if self._counter is None or not self._counter.try_take():
            return False
        self._held = True
        return True

    def release(self) -> None:
        if self._held:
            self._held = False
            self._counter.give_back()


async def _read_document(resp: httpx.Response, kind: str,
                         admission: "_DocAdmission | None") -> bytes:
    """Admission slot first, then the body under MAX_DOC_BYTES. On any failure
    while reading (oversize, timeout, client cancel) the caller,
    _fetch_origin, gives the slot back."""
    if admission is None or not await admission.try_acquire():
        raise _DocBusy(kind)
    try:
        return await _read_capped(resp, MAX_DOC_BYTES, too_large=_DocTooLarge)
    except _DocTooLarge as exc:
        exc.kind = kind
        raise
    except _UndecodableBody:
        raise _DocReadFailed(kind, documents.DocOutcome.UNDECODABLE) from None
    except httpx.DecodingError:
        raise _DocReadFailed(kind, documents.DocOutcome.DECODE_FAILED) from None


def _body_coding(resp: httpx.Response) -> str | None:
    """The single accepted Content-Encoding ("gzip" or "deflate"), or None for
    identity. Pentest F1: httpx decoded every layer of a stacked encoding a
    whole raw chunk at a time, so 682 bytes of ``gzip, gzip`` became ~300 MB
    before the cap was checked. Stacked or unknown codings are refused."""
    codings = [c.strip().lower() for c in resp.headers.get("content-encoding", "").split(",")]
    codings = [c for c in codings if c and c != "identity"]
    if not codings:
        return None
    if len(codings) > 1:
        raise _UndecodableBody()
    if codings[0] in ("gzip", "x-gzip"):
        return "gzip"
    if codings[0] == "deflate":
        return "deflate"
    raise _UndecodableBody()


class _CappedDecoder:
    """Incremental gzip/deflate decoder whose output never exceeds ``limit``.

    gzip: every member is decoded (concatenated members are legal).
    deflate: zlib-wrapped or raw DEFLATE, chosen from the first two bytes
    (RFC 1950 header check) so a stream split anywhere is decoded the same.
    A stream that ends before its end marker is a DecodingError (fail closed).
    """

    def __init__(self, coding: str, limit: int, *,
                 too_large: type[_BodyTooLarge] = _BodyTooLarge):
        self.coding = coding
        self.limit = limit
        self.too_large = too_large
        self.total = 0
        self.out: list[bytes] = []
        self._dec = zlib.decompressobj(zlib.MAX_WBITS | 16) if coding == "gzip" else None
        self._head = b""

    def _emit(self, data: bytes) -> None:
        while data:
            try:
                # max_length bounds this call's output; a shorter result
                # means all of ``data`` was consumed.
                piece = self._dec.decompress(data, self.limit - self.total + 1)
            except zlib.error:
                raise httpx.DecodingError("invalid compressed body") from None
            self.total += len(piece)
            if self.total > self.limit:
                raise self.too_large()
            self.out.append(piece)
            data = self._dec.unconsumed_tail
            if self._dec.eof:
                # RFC 1952 allows zero padding after a member, and some
                # intermediaries append CRLF; only gzip magic starts another.
                rest = self._dec.unused_data.lstrip(b"\x00\r\n\t ")
                if self.coding == "gzip" and rest[:1] == b"\x1f":
                    self._dec = zlib.decompressobj(zlib.MAX_WBITS | 16)
                    data = rest
                elif rest:
                    raise httpx.DecodingError("data after end of compressed body")

    def feed(self, raw: bytes) -> None:
        if self._dec is None:  # deflate: sniff the header first
            self._head += raw
            if len(self._head) < 2:
                return
            b0, b1 = self._head[0], self._head[1]
            zlib_wrapped = (b0 & 0x0F) == 8 and (b0 * 256 + b1) % 31 == 0
            self._dec = zlib.decompressobj(zlib.MAX_WBITS if zlib_wrapped else -zlib.MAX_WBITS)
            raw, self._head = self._head, b""
        self._emit(raw)

    def finish(self) -> bytes:
        if self._dec is None:
            if self._head:
                raise httpx.DecodingError("truncated compressed body")
            return b""  # empty body (e.g. HEAD)
        if not self._dec.eof:
            raise httpx.DecodingError("truncated compressed body")
        return b"".join(self.out)


async def _read_capped(resp: httpx.Response, limit: int, *,
                       too_large: type[_BodyTooLarge] = _BodyTooLarge) -> bytes:
    """Collect a streamed body, decoded, stopping as soon as it passes ``limit``.

    B-5: a declared Content-Length over the cap is refused before any body
    byte is read; otherwise reading stops at the first chunk that crosses it.
    Raw bytes are decompressed here with the output bounded by the cap, so a
    compression bomb costs at most ``limit`` bytes of memory (pentest F1).
    ``too_large`` is the class raised on overflow (the document path passes
    _DocTooLarge for its own 413 body); stacked/unknown codings still raise
    _UndecodableBody for every caller.
    """
    declared = resp.headers.get("content-length", "").strip()
    if declared.isdigit() and int(declared) > limit:
        raise too_large()
    coding = _body_coding(resp)
    if coding is None:
        chunks: list[bytes] = []
        total = 0
        async for raw in resp.aiter_raw():
            total += len(raw)
            if total > limit:
                raise too_large()
            chunks.append(raw)
        return b"".join(chunks)
    dec = _CappedDecoder(coding, limit, too_large=too_large)
    saw_bytes = False
    async for raw in resp.aiter_raw():
        if raw:
            saw_bytes = True
            dec.feed(raw)
    if not saw_bytes:
        return b""  # a compressed coding with no body at all (HEAD, 204-like)
    return dec.finish()


def _decode_body(resp: httpx.Response, body: bytes) -> str:
    """Exactly what ``resp.text`` returns for ``body`` (httpx 0.28 decodes
    ``content`` with ``resp.encoding or "utf-8"`` and errors="replace")."""
    return body.decode(resp.encoding or "utf-8", errors="replace")


# B-4: data: and blob: are resolved inside the renderer without network access.
_PLAYWRIGHT_LOCAL_SCHEMES = ("data", "blob")
_SUBRESOURCE_METHODS = ("GET", "HEAD")
_SUBRESOURCE_REQUEST_HEADERS = ("user-agent", "accept", "accept-language")
# The body handed to Chromium is already decoded and complete; cookies never
# enter the browser profile.
_SUBRESOURCE_DROP_HEADERS = frozenset(
    {"set-cookie", "content-encoding", "content-length", "transfer-encoding"}
)


async def _fetch_subresource(request) -> tuple[int, dict[str, str], bytes]:
    """Fetch one browser request through the pinned client (B-4).

    Raises on anything that must not reach the network. Redirects are NOT
    followed here: the 3xx goes back to Chromium, whose next hop re-enters the
    route handler and the pinned client, and keeps ``page.url`` truthful for
    the F-C4 trust re-check.
    """
    method = request.method
    if method not in _SUBRESOURCE_METHODS:
        raise ValueError(f"Blocked method: {method}")
    url = await validate_url_async(request.url)
    client = _http_client
    if client is None:
        raise ValueError("HTTP client not ready")
    headers = {k: v for k, v in (request.headers or {}).items()
               if k.lower() in _SUBRESOURCE_REQUEST_HEADERS}
    # The page document itself gets the same cap as a non-rendered fetch;
    # only true subresources get the smaller cap (independent review, round 4).
    try:
        is_navigation = bool(request.is_navigation_request())
    except Exception:
        is_navigation = False
    cap = MAX_HTML_BYTES if is_navigation else PLAYWRIGHT_SUBRESOURCE_MAX_BYTES
    try:
        async with asyncio.timeout(ORIGIN_DEADLINE):
            async with client.stream(method, url, headers=headers,
                                     follow_redirects=False) as resp:
                body = await _read_capped(resp, cap)
                out_headers = {k: v for k, v in resp.headers.items()
                               if k.lower() not in _SUBRESOURCE_DROP_HEADERS}
                return resp.status_code, out_headers, body
    except TimeoutError:
        raise httpx.ReadTimeout("subresource fetch exceeded ORIGIN_DEADLINE") from None


async def _block_internal_requests(route):
    """G3/B-4: no request from the renderer goes to the network directly.

    Chromium resolves names itself, so validating and then continuing was a
    DNS-rebinding TOCTOU. Every http(s) GET/HEAD is fetched through the pinned
    client and fulfilled; local schemes continue; everything else aborts.
    """
    url = route.request.url
    scheme = url.split(":", 1)[0].lower() if ":" in url else ""
    if scheme in _PLAYWRIGHT_LOCAL_SCHEMES:
        await route.continue_()
        return
    try:
        if scheme not in ("http", "https"):
            raise ValueError(f"Blocked scheme: {_scheme_name(scheme)}")
        status, headers, body = await _fetch_subresource(route.request)
    except Exception as exc:
        log.warning("Playwright SSRF blocked sub-resource: %s (%s)",
                    inj.redact_url(url), _log_exc(exc, 200, url))
        await route.abort("blockedbyclient")
        return
    await route.fulfill(status=status, headers=headers, body=body)


async def _refuse_web_socket(ws):
    """B-4: page.route never sees WebSockets. Never connect_to_server()."""
    log.warning("Playwright WebSocket blocked: %s", inj.redact_url(ws.url))
    await ws.close()


async def _close_extra_page(page):
    """H9: a popup (window.open, target=_blank) is a second page. Only the
    page being rendered may exist in the context; close anything else."""
    try:
        log.warning("Playwright popup blocked: %s",
                    inj.redact_url(getattr(page, "url", "") or ""))
        await page.close()
    except Exception as exc:
        log.debug("Closing Playwright popup failed: %s", _log_exc(exc))


# --- G5 FIX: Limit concurrent Playwright renders to prevent OOM ---
_playwright_semaphore = asyncio.Semaphore(3)


async def render_with_playwright(url: str) -> tuple[str, str] | None:
    """Render a JS-heavy page with Playwright.

    Returns ``(html, final_url)``. The browser follows HTTP redirects, meta
    refresh and JS navigation, so the caller MUST re-check trust against
    ``final_url`` (F-C4) before treating the rendered DOM as trusted.
    """
    browser = await _get_healthy_browser()
    if not browser:
        return None
    async with _playwright_semaphore:
        return await _render_with_playwright_inner(browser, url)


async def _render_with_playwright_inner(browser, url: str) -> tuple[str, str] | None:
    """Inner render logic, called under the concurrency semaphore."""
    context = None
    try:
        # H9: the guard lives on the CONTEXT. page.route covers one page, so a
        # popup's requests were resolved and dialled by Chromium itself.
        context = await browser.new_context(
            user_agent="MarkdownForAgents/1.0 (Playwright)",
            # B-4: service-worker fetches bypass request routing.
            service_workers="block",
        )
        # G3 FIX: Block sub-resource requests to internal IPs
        await context.route("**/*", _block_internal_requests)
        # B-4: WebSockets bypass request routing; refuse them all.
        await context.route_web_socket("**/*", _refuse_web_socket)
        page = await context.new_page()
        # H9: registered after our own page exists, so it only sees popups.
        context.on("page", _close_extra_page)
        await page.goto(url, wait_until="networkidle", timeout=PLAYWRIGHT_TIMEOUT)
        # Wait a beat for late-binding JS frameworks
        await page.wait_for_timeout(1000)
        html = await page.content()
        final_url = page.url or ""
        log.info("Playwright rendered %s (%d bytes)", inj.redact_url(url), len(html))
        return html, final_url
    except Exception as exc:
        log.warning("Playwright render failed for %s: %s", inj.redact_url(url),
                    _log_exc(exc, url=url))
        return None
    finally:
        if context:
            # Closes the rendered page and any popup still open.
            await context.close()


def is_url(path: str) -> bool:
    return path.startswith("http://") or path.startswith("https://")


# C-2: an ASCII control character (CR/LF/NUL/DEL ...) in a header that
# becomes the fetch target is never legitimate; refuse it with 400.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


class HeaderControlCharError(ValueError):
    """A target-building header contained an ASCII control character."""


class UrlCredentialsError(ValueError):
    """The URL to fetch carries userinfo (``user:password@host``)."""


_NAMED_SCHEMES = frozenset({"file", "ftp", "gopher", "data", "javascript", "blob",
                            "ws", "wss", "mailto", "chrome", "about", "dict", "ldap"})


def _scheme_name(scheme: str) -> str:
    """A blocked scheme as logged: a well-known name, or "[other]" (a "scheme"
    parsed from "token:secret@host" is the caller's token)."""
    return scheme if scheme.lower() in _NAMED_SCHEMES else "[other]"


def _refuse_userinfo(url: str) -> None:
    """A caller-supplied URL with credentials is refused before it is fetched
    or logged: a password in the URL would otherwise go to the origin as
    Basic auth and into every log line that names the URL. The test is the
    a2a-gateway's: any "@" in the authority (the text between "//" and the
    first "/", "?" or "#", which is what urlsplit calls the netloc)."""
    rest = url.split("//", 1)[1] if "//" in url else ""
    if "@" in re.split(r"[/?#]", rest, maxsplit=1)[0]:
        raise UrlCredentialsError("URL carries credentials (userinfo)")


def _refuse_ambiguous_userinfo(raw_path: bytes) -> None:
    """Path mode receives the page URL percent-decoded by the server, so a
    password holding an encoded "/", "?" or "#" ("user:ab%2Fcd@host") ends
    the authority early and the rest reads as path, query or fragment: the
    credentials would reach the fetch and the logs as a host, port and path.
    Such a target (any %2F, %3F or %23 before an "@" or %40 in the raw path)
    is refused as carrying credentials. A URL that needs both can be sent
    as /md?url=, whose parameter is decoded exactly once."""
    text = raw_path.decode("latin-1").lower()
    cuts = [i for i in (text.find("%2f"), text.find("%3f"), text.find("%23")) if i >= 0]
    if cuts and ("@" in text[min(cuts):] or "%40" in text[min(cuts):]):
        raise UrlCredentialsError("URL carries credentials (userinfo)")


def _reject_control_chars(name: str, value: str) -> None:
    if _CONTROL_CHARS.search(value):
        raise HeaderControlCharError(f"Control character in {name}")


async def build_origin_url(request: Request, path: str) -> tuple[str | None, bool, str]:
    """Returns (url, try_native_markdown_first, mode). Validates URLs against SSRF.

    C1: the mode that actually FIRED is returned, not inferred from config.
    ORIGIN_BACKEND is process-wide, so a URL-shaped path sent to a
    sidecar-configured instance takes the mode-1 branch and must still be
    scanned. Gating on "is ORIGIN_BACKEND set" would bypass detection on
    genuinely untrusted URLs.
    """
    # Mode 1: URL-path proxy — agent sends target URL as path
    if is_url(path):
        url = path
        # /md?url= passes the target as `path`; its incoming query is the
        # url= parameter itself, not part of the target (cv-api-001).
        if request.url.query and not getattr(request.state, "md_query", False):
            url += f"?{request.url.query}"
        _refuse_userinfo(url)
        if not getattr(request.state, "md_query", False):
            _refuse_ambiguous_userinfo(request.scope.get("raw_path") or b"")
        await validate_url_async(url)
        return url, True, "path"

    # Mode 2: Header proxy (nginx integration)
    explicit = request.headers.get("x-original-url")
    if explicit:
        _reject_control_chars("X-Original-URL", explicit)
        _refuse_userinfo(explicit)
        await validate_url_async(explicit)
        return explicit, False, "header"

    # Mode 3: Sidecar
    if ORIGIN_BACKEND:
        url = f"{ORIGIN_BACKEND}/{path}"
        if request.url.query:
            url += f"?{request.url.query}"
        await validate_url_async(url)  # G4 FIX: validate sidecar URLs against SSRF
        return url, False, "sidecar"

    # Reconstruct from forwarded headers — validate scheme
    scheme = request.headers.get("x-forwarded-proto", "https")
    if scheme not in ("http", "https"):
        raise ValueError(f"Blocked X-Forwarded-Proto scheme: {_scheme_name(scheme)}")
    host = request.headers.get("x-forwarded-host")
    if not host:
        return None, False, "none"
    _reject_control_chars("X-Forwarded-Host", host)
    if re.search(r"[/?#\\\s]", host):
        # A host and optional port only: "example.org?item=" would make the
        # request path part of a query that no log line shows as one.
        raise ValueError("Malformed X-Forwarded-Host")
    url = f"{scheme}://{host}/{path}"
    if request.url.query:
        url += f"?{request.url.query}"
    _refuse_userinfo(url)
    await validate_url_async(url)
    return url, False, "forwarded"


def trust_host(url: str) -> str:
    """Resolve the trust host using httpx's OWN parser.

    F-H8 / CISO condition 11: the previous design derived trust from
    `urlparse().hostname` while the fetch used httpx's parser. Any string the
    two disagree about is a total trust bypass. Deriving the host from the
    same object used to fetch removes the differential entirely.
    """
    try:
        return (httpx.URL(url).host or "").lower()
    except Exception:
        return ""


def is_trusted(mode: str, url: str, trusted_hosts=INJECTION_TRUSTED_HOSTS) -> bool:
    """Trust = f(mode, resolved host) — never mode alone (spec §2, F1).

    Mode 1 (path) is NEVER trusted, even on a sidecar-configured host (C1).
    """
    if mode == "sidecar":
        return True
    if mode in ("header", "forwarded"):
        host = trust_host(url)
        return bool(host) and host in trusted_hosts
    return False


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _effective_port(url: httpx.URL) -> int | None:
    """Explicit port, else the scheme default (httpx drops default ports)."""
    return url.port if url.port is not None else _DEFAULT_PORTS.get(url.scheme.lower())


def _revalidate_trust(origin_url: str, response, mode: str,
                      trusted: bool, scan_enabled: bool) -> tuple[bool, bool]:
    """Re-evaluate trust against the FINAL response host (F-C4, condition 3).

    Trust was decided pre-fetch, but `_http_client` follows redirects. Without
    this, `X-Original-URL: https://trusted.example/x` is classified trusted and any
    open redirect, CDN takeover or subdomain takeover then delivers attacker
    content UNSCANNED. Mode 3 is worse still — sidecar trust has no host check
    at all, so a compromised origin backend redirecting off-host inherits full
    trust.

    This is the primary defence against redirect-based trust laundering:
    `follow_redirects` stays True on the fetch client (operator ruling — most
    real sites redirect and turning it off breaks normal browsing), so nothing
    else catches a cross-host hop.

    B-3: the host alone is not enough — `https://trusted.example/x` 302ing to
    `http://trusted.example:8081/evil` is a different service. Trust survives only
    if the scheme and the effective port (defaults resolved) are unchanged.
    B-9: a hop to a host that is itself in INJECTION_TRUSTED_HOSTS keeps
    trust, under the same scheme/port rule.
    """
    if not trusted:
        return trusted, scan_enabled
    try:
        final_url = response.url
        final_host = (final_url.host or "").lower()
        final_scheme = final_url.scheme.lower()
        final_port = _effective_port(final_url)
    except Exception:
        final_host, final_scheme, final_port = "", "", None
    try:
        origin = httpx.URL(origin_url)
        origin_scheme = origin.scheme.lower()
        origin_port = _effective_port(origin)
    except Exception:
        origin_scheme, origin_port = "", None
    origin_host = trust_host(origin_url)
    # An http->https upgrade on default ports (http://h/ -> https://h/) is the
    # normal canonical redirect and is safer, so it keeps trust; any other
    # scheme change (incl. the https->http downgrade) revokes.
    upgrade = (origin_scheme == "http" and final_scheme == "https"
               and origin_port == 80 and final_port == 443)
    if not final_host:
        reason = "host_changed"
    elif final_scheme != origin_scheme and not upgrade:
        reason = "scheme_changed"
    elif not upgrade and (final_port is None or final_port != origin_port):
        reason = "port_changed"
    elif final_host == origin_host or final_host in INJECTION_TRUSTED_HOSTS:
        return trusted, scan_enabled
    else:
        reason = "host_changed"
    injection_log.warning(
        "trust_revoked reason=%s mode=%s from=%s to=%s urlhash=%s",
        reason, mode, origin_host or "-", final_host or "-",
        inj.url_fingerprint(origin_url),
    )
    # Forced scan, still gated on INJECTION_DETECTION so the off state keeps
    # its structural byte-identity guarantee (nothing scans anywhere). That
    # switch is NOT the rollback path: per CISO condition 13, rollback is an
    # INJECTION_TRUSTED_HOSTS correction or redeploying the previous image tag,
    # never INJECTION_DETECTION=off without explicit operator authorisation.
    return False, INJECTION_DETECTION


class _PlaywrightFinal:
    """Adapts a Playwright ``page.url`` string to the ``response.url.host``
    shape `_revalidate_trust` reads, using httpx's parser (condition 11).
    An unparseable final URL leaves ``url`` as None, which `_revalidate_trust`
    treats as an empty host and therefore revokes trust (fail closed)."""

    def __init__(self, final_url: str):
        try:
            self.url = httpx.URL(final_url or "")
        except Exception:
            self.url = None


def make_response(markdown: str, source: str, method: str) -> Response:
    tokens = estimate_tokens(markdown)
    headers = {
        "x-markdown-tokens": str(tokens),
        "x-markdown-source": source,
        "content-signal": CONTENT_SIGNAL,
        "vary": "accept",
        "x-converted-by": "markdown-for-agents/1.0",
    }
    return Response(
        content="" if method == "HEAD" else markdown,
        status_code=200,
        media_type="text/markdown; charset=utf-8",
        headers=headers,
    )


async def _scan_in_executor(html, markdown, **kwargs):
    """Run detection off the event loop.

    F-H3 / CISO condition 8: ~22 regex detectors over up to 5 MB, inline in an
    async handler, with `--workers 1`. convert_html_to_markdown was already
    correctly deferred; detection must be too or one adversarial page stalls
    every concurrent request.

    OD-10: the scan is bounded by INJECTION_SCAN_TIMEOUT. On expiry
    asyncio.TimeoutError propagates and the caller fails closed (403,
    X-Injection-Blocked: scan_timeout). The worker THREAD cannot be cancelled
    — Python has no thread cancellation — so a pathological scan keeps
    running in the scan executor until it finishes on its own; only the
    request is released. The parse cap (INJECTION_PARSE_MAX_CHARS) is what
    keeps that orphaned work short, and B-8's dedicated bounded executor is
    what stops orphans starving conversion.
    """
    loop = asyncio.get_running_loop()
    future = loop.run_in_executor(
        _scan_executor, functools.partial(inj.scan_and_defang, html, markdown, **kwargs)
    )
    return await asyncio.wait_for(future, timeout=INJECTION_SCAN_TIMEOUT)


async def _finalise(*, markdown: str, html: str | None, source: str,
                    request: Request, origin_url: str, mode: str,
                    trusted: bool, scan_enabled: bool, req_start: float) -> Response:
    """The single exit point for successful conversions.

    Structure matters here. When `scan_enabled` is false this function takes
    today's path VERBATIM before touching any header, frontmatter, defang or
    envelope code — that is what makes `INJECTION_DETECTION=off` byte-identical
    structurally rather than by careful matching (architecture §9).

    `native` is handled separately throughout: today's native branch returns
    with NO frontmatter, NO cache write and NO X-Cache header. A single unified
    finaliser would silently add all three, which is an output change with
    detection off (architecture D3).
    """
    native = source == "native"
    trust_class = "trusted" if trusted else "untrusted"

    # ---------------- detection off: prior behaviour, verbatim -------------
    if not scan_enabled:
        # Ordering is frontmatter -> envelope -> body (architecture §4). The
        # frontmatter must sit at byte 0 to parse as YAML, so the envelope
        # wraps the body ONLY — it must not swallow the frontmatter block.
        # The envelope is a framing control, not a detection result, so it is
        # independent of INJECTION_DETECTION (CISO condition 4). It is NOT
        # independent of trust: trusted hosts keep byte-identical output
        # (operator ruling — a trusted host's output must not change).
        envelope = INJECTION_ENVELOPE and not trusted
        frontmatter = "" if native else extract_frontmatter(html)
        body = _assemble_body(frontmatter, markdown, envelope)
        if not native:
            # A-8: cache the unwrapped body; the nonce is minted per response.
            _cache_set(origin_url, markdown, source, estimate_tokens(body), trust_class,
                       None, frontmatter=frontmatter, envelope=envelope)
        _record_request((time.time() - req_start) * 1000, cache_hit=False)
        resp = make_response(body, source, request.method)
        if not native:
            resp.headers["X-Cache"] = "MISS"
        # `bypassed` makes the F1 trust decision externally testable
        # (architecture §4). Emitted only when detection is enabled, so the
        # off path gains no header at all (§9 byte identity).
        if INJECTION_DETECTION:
            resp.headers["X-Injection-Detection"] = "bypassed"
        return resp

    # ---------------- scan ------------------------------------------------
    page_host = trust_host(origin_url)
    fm_parts = extract_frontmatter_parts(html)
    try:
        verdict, cleaned = await _scan_in_executor(
            html, markdown,
            page_host=page_host,
            mode=mode,
            trusted=trusted,
            frontmatter_text=" ".join(fm_parts.values()),
            block_threshold=INJECTION_BLOCK_THRESHOLD,
            annotate_threshold=INJECTION_ANNOTATE_THRESHOLD,
            max_scan_bytes=INJECTION_MAX_SCAN_BYTES,
            parse_max_chars=INJECTION_PARSE_MAX_CHARS,
        )
    except asyncio.TimeoutError:
        # OD-10: fail closed on the wall-clock bound. The block reason is a
        # constant; the log line carries no page content.
        verdict = replace(inj.Verdict.error(mode, trusted, html is not None), signals=())
        _record_injection(verdict)
        injection_log.error(
            inj.format_log_line(url=origin_url, verdict=verdict, source=source)
            + " reason=scan_timeout"
        )
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=False)
        return _blocked_response(verdict, request, reason="scan_timeout")
    except Exception as exc:
        # D1: deterministic detectors fail CLOSED. The house style elsewhere in
        # this file (render_with_playwright's `except: return None`) degrades
        # PERMISSIVELY; pattern-matching it here would serve unscanned content
        # on a malformed-HTML IndexError. This feature inverts the precedent.
        log.error("Detector raised on %s: %s", inj.redact_url(origin_url),
                  _log_exc(exc, 200, origin_url))
        verdict = inj.Verdict.error(mode, trusted, html is not None)
        _record_injection(verdict)
        injection_log.error(inj.format_log_line(url=origin_url, verdict=verdict, source=source))
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=False)
        return _blocked_response(verdict, request)

    verdict = await _maybe_classify(cleaned, verdict)
    _record_injection(verdict)

    # Severity ladder: ERROR for block (stderr -> journald err, OD-16),
    # WARNING for annotate and INFO for a sub-threshold score >= 10 (both
    # stdout -> journald info; the verdict= field carries the band). The
    # sub-threshold rung is CISO
    # condition 13 — without it an attacker can probe for the threshold by
    # walking the score upward and see nothing logged until they cross it.
    line = inj.format_log_line(url=origin_url, verdict=verdict, source=source)
    if verdict.band == "block":
        injection_log.error(line)
    elif verdict.band == "annotate":
        injection_log.warning(line)
    elif verdict.score >= 10:
        injection_log.info(line)

    if verdict.band == "block":
        # Blocks are NOT errors — a successful detection must not pollute
        # /stats.errors (architecture §4).
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=False)
        return _blocked_response(verdict, request)

    # frontmatter -> envelope -> body (architecture §4). Frontmatter at byte 0.
    envelope = INJECTION_ENVELOPE and not trusted
    frontmatter = "" if native else build_frontmatter(html, verdict)
    body = _assemble_body(frontmatter, cleaned, envelope)

    if not native:
        # A-8: cache the unwrapped (defanged) body; nonce minted per response.
        _cache_set(origin_url, cleaned, source, estimate_tokens(body),
                   trust_class, verdict.to_cache(),
                   frontmatter=frontmatter, envelope=envelope)

    _record_request((time.time() - req_start) * 1000, cache_hit=False)
    resp = make_response(body, source, request.method)
    if not native:
        resp.headers["X-Cache"] = "MISS"
    _apply_injection_headers(resp, verdict)
    return resp


def _blocked_response(verdict, request: Request, reason: str | None = None) -> Response:
    """403 with an EMPTY body.

    C8: line 487 already returns 403 with an explanatory body for URL
    validation. This one is deliberately empty — a body would be a decision
    oracle for an adversarial page author. A typical agent-side fetch
    wrapper (verified 2026-10-04) fails closed on any non-200 with "proxy
    returned HTTP 403" and does not print X-Injection-Blocked; the reason is
    in the header and the mfa-injection log.
    """
    resp = Response(content=b"", status_code=403, media_type="text/markdown; charset=utf-8")
    # OD-8: a block caused solely by truncation names the constant
    # "truncated" (never page-derived); only a real detector error says so.
    # OD-10: `reason` is only ever a caller-side constant ("scan_timeout").
    # OD-14: a score-based block says the constant "policy"; the score and
    # signal names go to the mfa-injection log line only.
    if reason:
        blocked = reason
    elif "detector_error" in verdict.signals:
        blocked = "detector_error"
    elif inj.signals_header(verdict.signals):
        blocked = "policy"
    else:
        blocked = "truncated" if verdict.truncated else "detector_error"
    resp.headers["X-Injection-Blocked"] = blocked
    resp.headers["X-Injection-Detection"] = "on"
    return resp


def _apply_injection_headers(resp: Response, verdict) -> None:
    """Enum-only headers (C7).

    OD-14: band only. X-Injection-Score and X-Injection-Signals are no longer
    emitted; the annotate band is carried by the `untrusted: true`
    frontmatter key and the detail by the mfa-injection log line.
    """
    resp.headers["X-Injection-Detection"] = "bypassed" if verdict.trusted else "on"


async def _maybe_classify(markdown: str, verdict):
    """Escalate ambiguous cases to the local embedding classifier.

    Invoked only when the classifier is enabled, the content is untrusted and
    the band is `annotate` (architecture §5). Any failure adds
    `classifier_unavailable` and returns the deterministic verdict with band
    and score UNCHANGED — never `clean` (C5 + C6).
    """
    global _classifier_state
    if not INJECTION_CLASSIFIER or verdict.trusted or verdict.band != "annotate":
        return verdict
    try:
        from . import injection_classifier as clf  # noqa: PLC0415
    except ImportError:  # pragma: no cover - container layout
        import injection_classifier as clf  # noqa: PLC0415
    try:
        hit, status = await clf.classify(
            markdown,
            base_url=OLLAMA_BASE_URL,
            timeout=INJECTION_CLASSIFIER_TIMEOUT,
            max_spans=INJECTION_CLASSIFIER_MAX_SPANS,
            threshold=INJECTION_CLASSIFIER_THRESHOLD,
            ssl_ca_bundle=SSL_CA_BUNDLE,
        )
    except Exception as exc:  # pragma: no cover - clf.classify never raises
        log.warning("Classifier raised (contract violation): %s",
                    _log_exc(exc, 200))
        hit, status = False, "unavailable"
    _classifier_state = "ok" if status == "ok" else "degraded"
    return verdict.with_classifier(
        signal="classifier_injection" if hit else None,
        status=status,
        block_threshold=INJECTION_BLOCK_THRESHOLD,
        annotate_threshold=INJECTION_ANNOTATE_THRESHOLD,
    )


# --------------------------------------------------------------------------
# Document conversion (docs/markitdown-spec.md §2.5). Detection and conversion
# logic lives in documents.py / doc_worker.py; this is wiring only.
# --------------------------------------------------------------------------

_DOC_LOG_ERROR_OUTCOMES = frozenset({
    documents.DocOutcome.INTERNAL_ERROR, documents.DocOutcome.REAP_FAILED,
})


def _doc_log(outcome, *, kind: str | None, origin_url: str, in_bytes: int = 0,
             out_bytes: int = 0, started: float, rc: int | None = None,
             exc: str = "-") -> None:
    """One line per document request (spec §8.4, REQ-MID-018 / MID-C10):
    enums, integers and the URL fingerprint only — never URL text, filename,
    Content-Type or document text."""
    level = (logging.ERROR if outcome in _DOC_LOG_ERROR_OUTCOMES
             else logging.INFO if outcome is documents.DocOutcome.OK
             else logging.WARNING)
    log.log(
        level,
        "doc kind=%s outcome=%s bytes=%d out_bytes=%d ms=%d rc=%s exc=%s urlhash=%s",
        kind or "-", outcome.value, in_bytes, out_bytes, documents.elapsed_ms(started),
        "-" if rc is None else rc, exc, inj.url_fingerprint(origin_url),
    )


def _doc_error(outcome, *, kind: str | None, origin_url: str, req_start: float,
               started: float | None = None, in_bytes: int = 0,
               rc: int | None = None, exc: str = "-") -> Response:
    """Every document failure: counters, one log line, error=True, and a
    CONSTANT body (CISO condition 9 — agent chat bridges consume bodies)."""
    status, text = documents.ERROR_RESPONSES[outcome]
    _record_doc_outcome(outcome)
    _doc_log(outcome, kind=kind, origin_url=origin_url, in_bytes=in_bytes,
             started=req_start if started is None else started, rc=rc, exc=exc)
    _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
    resp = PlainTextResponse(text, status_code=status)
    if outcome is documents.DocOutcome.BUSY:
        resp.headers["Retry-After"] = documents.RETRY_AFTER_SECONDS
    return resp


async def _acquire_doc_slot() -> bool:
    """Wait at most DOC_QUEUE_TIMEOUT for a conversion slot (REQ-MID-009)."""
    if _doc_semaphore is None:
        return False
    try:
        await asyncio.wait_for(_doc_semaphore.acquire(), DOC_QUEUE_TIMEOUT)
    except TimeoutError:
        return False
    return True


async def _convert_document(*, kind: str, body: bytes | None, request: Request,
                            origin_url: str, mode: str, trusted: bool,
                            scan_enabled: bool, req_start: float,
                            admission: "_DocAdmission | None" = None) -> Response:
    """Spec §2.5, steps 0-7 in their binding order. Every failure is a static
    error; nothing escapes as a 500 and nothing is delivered unscanned.

    The caller passes the ONLY reference to ``body`` (A3): once the worker
    returns, the body is dropped and the admission slot is given back, so a
    slow injection scan or classifier never holds a body slot (MID-C2 bounds
    body memory; the markdown output is bounded by DOC_MAX_OUTPUT_BYTES)."""
    started = time.time()
    in_bytes = len(body) if body is not None else 0
    _record_doc_kind(kind)
    DocOutcome = documents.DocOutcome

    def fail(outcome, **extra) -> Response:
        return _doc_error(outcome, kind=kind, origin_url=origin_url, req_start=req_start,
                          started=started, in_bytes=in_bytes, **extra)

    # Step 0 (HL-2): unreachable while doc_ok is computed correctly; it exists
    # so a future edit to doc_ok cannot open an unscanned path.
    if not scan_enabled:
        return fail(DocOutcome.DETECTION_OFF)

    try:
        # Step 1: the read gate and the branch disagreed — fail closed.
        if body is None:
            return fail(DocOutcome.READ_GATE_MISMATCH)
        # Step 2: magic bytes; a mismatch is never reclassified.
        outcome = documents.verify_magic(kind, body)
        if outcome is not None:
            return fail(outcome)
        # Step 3: OOXML container pre-check, off the event loop.
        if kind in documents.OOXML_MAIN_PART:
            loop = asyncio.get_running_loop()
            outcome = await loop.run_in_executor(
                _zip_executor,
                functools.partial(
                    documents.zip_precheck, kind, body,
                    max_entries=DOC_ZIP_MAX_ENTRIES,
                    max_uncompressed=DOC_ZIP_MAX_UNCOMPRESSED_BYTES,
                    max_ratio=DOC_ZIP_MAX_RATIO,
                ),
            )
            if outcome is not None:
                return fail(outcome)
        # Step 4: a conversion slot within DOC_QUEUE_TIMEOUT.
        if not await _acquire_doc_slot():
            return fail(DocOutcome.BUSY)
        # Step 5: the killable, rlimited, sandboxed child.
        try:
            result = await documents.run_worker(
                kind, body, timeout=DOC_CONVERT_TIMEOUT,
                max_output=DOC_MAX_OUTPUT_BYTES, mem_mb=DOC_CONVERT_MEMORY_MB,
            )
        finally:
            _doc_semaphore.release()
            body = None  # noqa: F841 — the last reference; frees the download
            if admission is not None:
                admission.release()
        if result.outcome is not DocOutcome.OK:
            return fail(result.outcome, rc=result.returncode, exc=result.exc_name)
        # Step 6: whitespace-only output is the existing 422.
        markdown = result.output.decode("utf-8", "replace")
        if not markdown.strip():
            return fail(DocOutcome.EMPTY, rc=result.returncode)
    except Exception as exc:
        # D1 mirror: 422, never a 500, never permissive. Only the exception
        # CLASS is logged — messages and tracebacks can carry document text
        # (zip member names, parser excerpts), which §8.4 keeps out of logs.
        return fail(DocOutcome.INTERNAL_ERROR,
                    exc=documents.validated_exc_name(type(exc).__name__.encode()))

    _record_doc_outcome(DocOutcome.OK)
    _doc_log(DocOutcome.OK, kind=kind, origin_url=origin_url, in_bytes=in_bytes,
             out_bytes=len(result.output), started=started, rc=result.returncode)
    # Step 7: the single scanned exit. _finalise is unchanged: source
    # "document" is not "native", so it caches, envelopes and scans with
    # html=None (no frontmatter beyond `untrusted: true` on annotate).
    return await _finalise(
        markdown=markdown, html=None, source="document", request=request,
        origin_url=origin_url, mode=mode, trusted=trusted,
        scan_enabled=scan_enabled, req_start=req_start,
    )


def _browser_connected() -> bool:
    """Whether the Playwright browser is up, read without restarting it (health has no side
    effects; a render restarts a disconnected browser through _get_healthy_browser)."""
    if not _browser:
        return False
    try:
        # Browser.contexts never raises after a crash; is_connected() reports the connection.
        return bool(_browser.is_connected())
    except Exception:
        return False


@app.api_route("/health", methods=["GET", "HEAD"])
async def health():
    """health/v1 (health_v1.py). The HTTP client is required; Playwright and the injection
    classifier are optional. The older fields stay for the deployment checks that assert them."""
    checks = []
    checks.append(health_v1.check("http_client", "ok", "ready") if _http_client is not None else
                  health_v1.check("http_client", "down", "not started"))
    browser_status = "disabled"
    if not PLAYWRIGHT_ENABLED:
        checks.append(health_v1.check("browser", "off", "not configured"))
    elif _browser_connected():
        browser_status = "active"
        checks.append(health_v1.check("browser", "ok", "connected"))
    else:
        browser_status = "failed"
        checks.append(health_v1.check("browser", "degraded", "not running; restarts on the next render"))
    if not INJECTION_CLASSIFIER:
        checks.append(health_v1.check("classifier", "off", "not configured"))
    elif _classifier_state == "degraded":
        checks.append(health_v1.check("classifier", "degraded", "last classification unavailable"))
    elif _classifier_state == "ok":
        checks.append(health_v1.check("classifier", "ok", "last classification ok"))
    else:
        checks.append(health_v1.check("classifier", "ok", "no classification yet"))
    body, code = health_v1.document("markdown-for-agents", __version__, checks, extra={
        "playwright": browser_status,
        # CISO condition 1: the resolved boolean, externally assertable.
        "injection": "on" if INJECTION_DETECTION else "off",
        "envelope": "on" if INJECTION_ENVELOPE else "off",
        # D4-2: deployment asserts on this before declaring a host healthy.
        "trusted_hosts": sorted(INJECTION_TRUSTED_HOSTS),
        # OD-10 scan bounds, so deployment can assert them externally.
        "parse_max_chars": INJECTION_PARSE_MAX_CHARS,
        "scan_timeout": INJECTION_SCAN_TIMEOUT,
        "classifier": _classifier_status(),
        # Spec §8.3: effective document config (deploy asserts "documents").
        "documents": "on" if DOCUMENTS_ENABLED else "off",
        "doc_max_bytes": MAX_DOC_BYTES,
        "doc_convert_timeout": DOC_CONVERT_TIMEOUT,
        "doc_max_output_bytes": DOC_MAX_OUTPUT_BYTES,
    })
    return JSONResponse(body, status_code=code, headers=health_v1.HEADERS)


@app.api_route("/md", methods=["GET", "HEAD"])
async def md_query(request: Request):
    """PRD 7 compatibility: GET /md?url=https://example.com/page → markdown.

    Forwards to the URL-path proxy handler so both API styles work.
    """
    url = request.query_params.get("url", "").strip()
    if not url:
        return PlainTextResponse(
            "Missing ?url= parameter. Example: /md?url=https://example.com",
            status_code=400,
        )
    if not is_url(url):
        return PlainTextResponse(
            "?url= must be an absolute http(s) URL",
            status_code=400,
        )
    request.state.md_query = True
    return await convert(request, url)


@app.api_route("/stats", methods=["GET", "HEAD"])
async def stats():
    with _stats_lock:
        total = _stats["total_requests"]
        hits = _stats["cache_hits"]
        misses = _stats["cache_misses"]
        errors = _stats["errors"]
        times = list(_stats["response_times"])

    hit_rate = hits / total if total > 0 else 0.0
    avg_time = sum(times) / len(times) if times else 0.0

    active_pw = 0
    if PLAYWRIGHT_ENABLED and _browser:
        try:
            active_pw = len(_browser.contexts)
        except Exception as exc:
            log.debug("Could not count Playwright contexts for /stats: %s", exc)

    with _cache_lock:
        cache_size = len(_cache)
        cache_bytes = _cache_bytes()

    with _stats_lock:
        injection = dict(_injection_stats)
        signal_counts = dict(_injection_signal_counts)
        doc = dict(_doc_stats)
        doc_kinds = dict(_doc_kind_counts)

    return JSONResponse({
        **injection,
        "injection_signal_counts": signal_counts,
        **doc,
        "doc_kind_counts": doc_kinds,
        "doc_conversion": "on" if DOCUMENTS_ENABLED else "off",
        "injection_detection": "on" if INJECTION_DETECTION else "off",
        "cache_bytes": cache_bytes,
        "total_requests": total,
        "cache_hit_rate": round(hit_rate, 4),
        "cache_hits": hits,
        "cache_misses": misses,
        "errors": errors,
        "avg_response_time_ms": round(avg_time, 2),
        "active_playwright_sessions": active_pw,
        "uptime_seconds": round(time.time() - _start_time, 1),
        "cache_size": cache_size,
        "cache_max_size": CACHE_MAX_SIZE,
        "cache_ttl_seconds": CACHE_TTL,
    })


@app.api_route("/{path:path}", methods=["GET", "HEAD"])
async def convert(request: Request, path: str):
    req_start = time.time()

    try:
        origin_url, try_native, mode = await build_origin_url(request, path)
    except HeaderControlCharError as exc:
        log.warning("Header rejected: %s", exc)
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse("Bad Request: control character in header", status_code=400)
    except UrlCredentialsError as exc:
        # Before any fetch, and the log line names neither the URL nor the
        # credentials (constant message).
        log.warning("URL validation rejected request: %s", exc)
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse(
            "Bad Request: URLs with credentials (user:password@) are refused",
            status_code=400,
        )
    except ValueError as exc:
        # CISO condition 9: static body, detail to logs only. The previous
        # code echoed the exception text, which embeds attacker-supplied URL
        # content, and agent chat bridges consume response bodies directly.
        log.warning("URL validation rejected request: %s", _log_exc(exc))
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse("Forbidden: URL failed validation", status_code=403)

    if not origin_url:
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse(
            "Cannot determine origin URL. Use /https://example.com/path or set ORIGIN_BACKEND.",
            status_code=502,
        )

    trusted = is_trusted(mode, origin_url)
    scan_enabled = INJECTION_DETECTION and not trusted
    trust_class = "trusted" if trusted else "untrusted"
    # Spec §2.2 / OD-MID-3 A: documents in path mode only, and only when they
    # will be scanned (HL-2). Path mode is never trusted, so scan_enabled
    # equals INJECTION_DETECTION here.
    doc_ok = DOCUMENTS_ENABLED and mode == "path" and scan_enabled

    # Check cache first
    cached = _cache_get(origin_url, trust_class, scan_enabled=scan_enabled)
    # Spec §8.1: a document entry is a MISS for a request that could not have
    # produced it (e.g. untrusted mode 2 after a path-mode fetch), so the
    # answer never depends on request order. The entry is NOT evicted.
    if cached is not None and cached.get("source") == "document" and not doc_ok:
        cached = None
    if cached is not None:
        _record_request((time.time() - req_start) * 1000, cache_hit=True)
        body = _assemble_body(cached.get("frontmatter", ""), cached["content"],
                              cached.get("envelope", False))
        resp = make_response(body, cached["source"], request.method)
        resp.headers["X-Cache"] = "HIT"
        # C4: replay the stored verdict so signals do not silently vanish on
        # the second request. Gated on INJECTION_DETECTION as well (D3) so the
        # guarantee is structural rather than dependent on _cache being an
        # in-process dict wiped on restart.
        if INJECTION_DETECTION and cached.get("verdict") is not None:
            _apply_injection_headers(
                resp, inj.Verdict.from_cache(cached["verdict"], mode=mode, trusted=trusted)
            )
        elif INJECTION_DETECTION and trusted:
            resp.headers["X-Injection-Detection"] = "bypassed"
        return resp

    # Host and fingerprint only: this line runs for every fetch, documents
    # included, and a caller URL can carry a credential in its query string.
    log.info("Fetching host=%s urlhash=%s (try_native=%s)",
             inj.sanitize_log_value(trust_host(origin_url)),
             inj.url_fingerprint(origin_url), try_native)

    client = _http_client
    if client is None:
        return PlainTextResponse("Service not ready", status_code=503)

    admission = _DocAdmission(_doc_admission) if doc_ok else None
    try:
        return await _fetch_and_convert(
            request=request, client=client, origin_url=origin_url,
            try_native=try_native, mode=mode, trusted=trusted,
            scan_enabled=scan_enabled, doc_ok=doc_ok, admission=admission,
            req_start=req_start,
        )
    finally:
        # A3: the single release point for every exit — returns, the
        # handled exceptions, and anything unexpected. Idempotent.
        if admission is not None:
            admission.release()


async def _fetch_and_convert(*, request: Request, client: httpx.AsyncClient,
                             origin_url: str, try_native: bool, mode: str,
                             trusted: bool, scan_enabled: bool, doc_ok: bool,
                             admission: "_DocAdmission | None",
                             req_start: float) -> Response:
    """Fetch the origin and convert it (HTML, native markdown or document).
    Split from ``convert`` only so the admission slot has one owner."""
    try:
        # --- Try native markdown first (URL-path proxy mode) ---
        if try_native:
            native_resp, body = await _fetch_origin(
                client, origin_url,
                headers={
                    "Accept": "text/markdown, text/html;q=0.9, */*;q=0.8",
                    "User-Agent": "MarkdownForAgents/1.0",
                },
                doc_ok=doc_ok, admission=admission,
            )
            native_ct = native_resp.headers.get("content-type", "")

            # B-12: exact media type. A substring test let
            # "text/html; x=text/markdown" skip the HTML detectors.
            if native_resp.status_code == 200 and _media_type(native_ct) == "text/markdown":
                trusted, scan_enabled = _revalidate_trust(
                    origin_url, native_resp, mode, trusted, scan_enabled
                )
                markdown = _decode_body(native_resp, body)
                # CISO condition 9: the native branch never enforced
                # MAX_HTML_BYTES. Cap before scanning, not after.
                if _utf8_len_exceeds(markdown, MAX_HTML_BYTES):
                    _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
                    return PlainTextResponse("Page too large for conversion", status_code=413)
                log.info("Native markdown from %s (%d bytes)", inj.redact_url(origin_url),
                         len(markdown))
                # C3: no HTML exists on this path, so the pre-conversion
                # detectors structurally cannot run. html=None says so honestly.
                return await _finalise(
                    markdown=markdown, html=None, source="native", request=request,
                    origin_url=origin_url, mode=mode, trusted=trusted,
                    scan_enabled=scan_enabled, req_start=req_start,
                )

            # Origin returned HTML (or something else) — use this response for conversion
            resp = native_resp
        else:
            # --- Sidecar/header mode: fetch HTML directly ---
            resp, body = await _fetch_origin(
                client, origin_url,
                headers={
                    "Accept": "text/html",
                    "User-Agent": "MarkdownForAgents/1.0",
                },
            )

    except _DocTooLarge as exc:
        # Spec §2.4: a document over MAX_DOC_BYTES (declared or streamed,
        # after decoding) has its own constant body.
        return _doc_error(documents.DocOutcome.TOO_LARGE, kind=exc.kind,
                          origin_url=origin_url, req_start=req_start)
    except _DocBusy as exc:
        # MID-C2: no admission slot; the body was never read.
        return _doc_error(documents.DocOutcome.BUSY, kind=exc.kind,
                          origin_url=origin_url, req_start=req_start)
    except _DocReadFailed as exc:
        # §2.4: refused or corrupt Content-Encoding on a document body. Same
        # status and constant body as the HTML path, plus the doc line and
        # doc_failed counter.
        return _doc_error(exc.outcome, kind=exc.kind,
                          origin_url=origin_url, req_start=req_start)
    except _BodyTooLarge:
        # B-5: the stream was closed as soon as the cap was crossed.
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse("Page too large for conversion", status_code=413)
    except httpx.InvalidURL as exc:
        # W4: InvalidURL is not a RequestError; uncaught it was a 500.
        log.warning("Invalid fetch URL rejected: %s", _log_exc(exc, url=origin_url))
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse("Bad Request: invalid URL", status_code=400)
    except httpx.TimeoutException:
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse("Origin timeout", status_code=504)
    except httpx.RequestError as exc:
        log.error("Origin request failed: %s", _log_exc(exc, url=origin_url))
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse("Origin unreachable", status_code=502)

    trusted, scan_enabled = _revalidate_trust(origin_url, resp, mode, trusted, scan_enabled)

    # H-MFA-5: Non-200 responses return generic error, never proxy raw HTML
    # B-11: always 502 with a constant body (a passed-through 204/304 with a
    # body violated HTTP); the origin's code travels in X-Origin-Status.
    if resp.status_code != 200:
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        error_resp = PlainTextResponse("Origin returned an error", status_code=502)
        error_resp.headers["X-Origin-Status"] = str(resp.status_code)
        return error_resp

    # Document branch (spec §2.5). The same pure document_kind() the read gate
    # used, so the two decisions cannot disagree. The body is handed over as
    # its ONLY reference (A3) so _convert_document can drop it and release
    # the admission slot before the scan; convert()'s finally covers the rest.
    if admission is not None:
        kind = documents.document_kind(resp)
        if kind is not None:
            handover = [body]
            body = None
            return await _convert_document(
                kind=kind, body=handover.pop(), request=request, origin_url=origin_url,
                mode=mode, trusted=trusted, scan_enabled=scan_enabled,
                req_start=req_start, admission=admission,
            )

    content_type = resp.headers.get("content-type", "")
    if "text/html" not in content_type:
        # CISO condition 9: this echoed the origin's Content-Type verbatim.
        # Verified live: agent chat bridges consume response bodies directly, so an
        # attacker-chosen Content-Type was a real injection channel. The body
        # is now a static string; the value goes to the log instead.
        # Constant: the origin chooses the value, and it could echo the page's
        # query (as a parameter, or as the media type itself).
        log.info("Rejected non-HTML content-type")
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse("Unsupported content type", status_code=415)

    # B-5: the declared and streamed sizes were capped in _fetch_origin.
    html = _decode_body(resp, body)

    # H-MFA-4: Run CPU-bound trafilatura in executor to avoid blocking event loop
    loop = asyncio.get_running_loop()
    markdown = await loop.run_in_executor(_convert_executor, convert_html_to_markdown, html)
    source = "converted"

    # If trafilatura produced empty/minimal output, try Playwright fallback
    # H-MFA-2: Use health-checked browser
    browser = await _get_healthy_browser()
    if browser and (not markdown or estimate_tokens(markdown) < MIN_CONTENT_TOKENS):
        log.info(
            "trafilatura returned %s for %s — trying Playwright render",
            "empty" if not markdown else f"minimal ({estimate_tokens(markdown)} tokens)",
            inj.redact_url(origin_url),
        )
        rendered = await render_with_playwright(origin_url)
        # B-6: the rendered DOM gets the same MAX_HTML_BYTES cap as fetched
        # HTML. Over the cap it is never converted; keep the static result if
        # there is one, else fail exactly as the static over-size path does.
        if rendered and _utf8_len_exceeds(rendered[0], MAX_HTML_BYTES):
            log.warning("Playwright HTML over MAX_HTML_BYTES for %s — not converted",
                        inj.redact_url(origin_url))
            if not markdown:
                return PlainTextResponse("Page too large for conversion", status_code=413)
            rendered = None
        if rendered:
            rendered_html, rendered_final_url = rendered
            rendered_md = await loop.run_in_executor(
                _convert_executor, convert_html_to_markdown, rendered_html
            )
            if rendered_md and estimate_tokens(rendered_md) > estimate_tokens(markdown or ""):
                # F-C4: the browser navigates independently of httpx (redirects,
                # meta refresh, JS location changes). Re-check trust against the
                # FINAL page.url exactly as the httpx path does, before the
                # rendered DOM replaces the fetched content.
                trusted, scan_enabled = _revalidate_trust(
                    origin_url, _PlaywrightFinal(rendered_final_url), mode,
                    trusted, scan_enabled,
                )
                markdown = rendered_md
                html = rendered_html  # use rendered HTML for frontmatter extraction
                source = "rendered"
                log.info("Playwright fallback produced %d tokens for %s", estimate_tokens(markdown),
                         inj.redact_url(origin_url))

    if not markdown:
        log.warning("All conversion methods produced no output for %s",
                    inj.redact_url(origin_url))
        _record_request((time.time() - req_start) * 1000, cache_hit=False, error=True)
        return PlainTextResponse(
            "Conversion produced no output",
            status_code=422,
        )

    # D3: this REPLACES the former frontmatter/cache/make_response tail rather
    # than being inserted before it. Leaving those lines in place alongside a
    # _finalise call is the bottom-up-edit trap that produces doubled
    # frontmatter. C2: this is after the Playwright block closes, so html and
    # markdown are final and scanning happens exactly once.
    return await _finalise(
        markdown=markdown, html=html, source=source, request=request,
        origin_url=origin_url, mode=mode, trusted=trusted,
        scan_enabled=scan_enabled, req_start=req_start,
    )
