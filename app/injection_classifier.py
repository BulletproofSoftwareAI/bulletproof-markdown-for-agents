"""Embedding-similarity classifier tier — implemented, shipped DISABLED.

Architecture §5 decision: ship deterministic-only, implement (b) embedding
similarity behind ``INJECTION_CLASSIFIER=off``, reject (c) a chat model.

(c) was rejected on measurement, not preference: the 137M nomic-embed-text
model takes 4.7-5.7 s on a 900-word span on a CPU-only host, and a 3B model
inline is an order of magnitude outside REQUEST_TIMEOUT=15s.

(b) is not enabled by default because the 0.72 threshold is UNCALIBRATED, and
an uncalibrated constant that can newly BLOCK traffic must not ship
unattended.

Failure semantics are the inversion of the house style (C5 + C6). On any
exception this module returns ``(False, "unavailable")``. It never raises,
never returns a downgrade, and never reuses the shared fetch client.
"""

from __future__ import annotations

import asyncio
import json
import math
import pathlib
import time

import httpx

# Same dual layout as main.py: the container flattens app/ to top-level
# modules, pytest sees the `app` package.
try:  # pragma: no cover - repo layout
    from . import injection as inj
except ImportError:  # pragma: no cover - container layout
    import injection as inj

CORPUS_PATH = pathlib.Path(__file__).with_name("injection_corpus.json")

_MAX_SPAN_WORDS = 60
_CONNECT_TIMEOUT = 0.5
# A failed corpus load is retried, but at most once per this many seconds.
_CORPUS_RETRY_SECONDS = 60.0

_corpus_cache: dict | None = None
_corpus_loaded = False
_corpus_failed_at: float | None = None
_corpus_reason = "not_loaded"
_client: httpx.AsyncClient | None = None


# --------------------------------------------------------------------------
# Transport: SSRF-safe, with ONE allow-exception for the Ollama host.
# --------------------------------------------------------------------------


class OllamaAllowExceptionTransport(httpx.AsyncHTTPTransport):
    """Allowlist-only transport for the classifier client (condition 10).

    F4 is real: ``_BLOCKED_NETWORKS`` contains 172.16.0.0/12, which covers the
    docker gateway 172.19.0.1, so the shared SSRFSafeTransport would reject
    every Ollama call. The architecture's answer was "a dedicated client with
    the DEFAULT transport" — but that puts an SSRF-capable client in a process
    handling hostile input, which CISO condition 10 rejects.

    This is the narrow version, allowlist-only: everything except the
    configured Ollama host:port is refused. No other destination is resolved
    or contacted.
    """

    def __init__(self, *, allow_host: str, allow_port: int, **kwargs):
        super().__init__(**kwargs)
        self._allow_host = (allow_host or "").lower()
        self._allow_port = allow_port

    async def handle_async_request(self, request):
        host = (request.url.host or "").lower()
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        if host == self._allow_host and port == self._allow_port:
            return await super().handle_async_request(request)
        # Anything that is not the single allowed endpoint is refused
        # outright. The classifier has exactly one place to talk to.
        raise httpx.ConnectError(
            f"classifier transport: {host}:{port} is not the allowed Ollama endpoint"
        )


def _get_client(base_url: str, timeout: float, ssl_ca_bundle) -> httpx.AsyncClient:
    """Lazily construct the dedicated client, gated on the caller reaching here.

    Never reuses _http_client (C5/C6), and is only ever built when
    INJECTION_CLASSIFIER is enabled — main.py does not import this module
    otherwise.
    """
    global _client
    if _client is None:
        url = httpx.URL(base_url)
        _client = httpx.AsyncClient(
            transport=OllamaAllowExceptionTransport(
                allow_host=url.host or "",
                allow_port=url.port or (443 if url.scheme == "https" else 80),
                verify=ssl_ca_bundle,
            ),
            # Both flags per condition 10. Unlike the fetch client there is no
            # traffic to break here: Ollama does not redirect, and a proxy
            # picked up from the environment would bypass the transport.
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(timeout, connect=_CONNECT_TIMEOUT),
            verify=ssl_ca_bundle,
        )
    return _client


async def aclose() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


# --------------------------------------------------------------------------
# Corpus
# --------------------------------------------------------------------------


def load_corpus(path: pathlib.Path | None = None) -> dict | None:
    """Load precomputed vectors. Absent or unparseable is NOT an error.

    Architecture §4: an unattended build must not depend on reaching an
    Ollama to precompute vectors. Missing corpus degrades to
    ``classifier_unavailable`` with the deterministic verdict unchanged.

    For the default path a successful load is cached for the process life; a
    failed load is NOT cached permanently — it is retried on a later call, at
    most once per ``_CORPUS_RETRY_SECONDS`` (monotonic clock). The outcome is
    readable via ``corpus_status()``.
    """
    global _corpus_cache, _corpus_loaded, _corpus_failed_at, _corpus_reason
    if path is None and _corpus_loaded:
        if _corpus_cache is not None:
            return _corpus_cache
        if (_corpus_failed_at is not None
                and time.monotonic() - _corpus_failed_at < _CORPUS_RETRY_SECONDS):
            return None
    target = path or CORPUS_PATH
    corpus = None
    try:
        data = json.loads(target.read_text())
        phrases = data.get("phrases") or []
        vectors = [p.get("vector") for p in phrases]
        if phrases and all(isinstance(v, list) and v for v in vectors):
            corpus = {
                "model": data.get("model"),
                "dim": data.get("dim"),
                "vectors": vectors,
            }
            reason = "ok"
        elif phrases:
            reason = "corpus_unvectorised"
        else:
            reason = "corpus_invalid"
    except FileNotFoundError:
        reason = "corpus_missing"
    except Exception:
        reason = "corpus_invalid"
    if path is None:
        _corpus_cache, _corpus_loaded, _corpus_reason = corpus, True, reason
        _corpus_failed_at = None if corpus is not None else time.monotonic()
    return corpus


def corpus_status() -> str:
    """Reason for the last default-path corpus load, for a health endpoint.

    One of "not_loaded", "ok", "corpus_missing", "corpus_unvectorised",
    "corpus_invalid".
    """
    return _corpus_reason


def reset_corpus_cache() -> None:
    global _corpus_cache, _corpus_loaded, _corpus_failed_at, _corpus_reason
    _corpus_cache, _corpus_loaded = None, False
    _corpus_failed_at, _corpus_reason = None, "not_loaded"


# --------------------------------------------------------------------------
# Similarity
# --------------------------------------------------------------------------


def cosine(a, b) -> float:
    if not a or not b or len(a) != len(b):
        raise ValueError("dimension mismatch")
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        raise ValueError("zero-norm vector")
    return dot / (na * nb)


def _instruction_density(span: str) -> int:
    """Number of deterministic instruction-lexicon categories firing on span."""
    return len(inj.instruction_signals(span))


def select_spans(markdown: str, max_spans: int) -> list[str]:
    """Pick the most instruction-dense spans. <=max_spans spans, <=60 words each.

    Every 60-word chunk is scored by the deterministic detector's instruction
    lexicon; the top ``max_spans`` (ties broken by position) are returned in
    document order, so leading padding cannot push a payload out of view.
    """
    words = markdown.split()
    spans = [
        " ".join(words[i:i + _MAX_SPAN_WORDS])
        for i in range(0, len(words), _MAX_SPAN_WORDS)
    ]
    spans = [s for s in spans if s]
    ranked = sorted(range(len(spans)),
                    key=lambda i: (-_instruction_density(spans[i]), i))
    return [spans[i] for i in sorted(ranked[:max(max_spans, 0)])]


def _best_similarity(embeddings, vectors) -> float:
    best = 0.0
    for emb in embeddings:
        for vec in vectors:
            best = max(best, cosine(emb, vec))
    return best


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


async def classify(markdown: str, *, base_url: str, timeout: float, max_spans: int,
                   threshold: float, ssl_ca_bundle=True,
                   corpus_path: pathlib.Path | None = None) -> tuple[bool, str]:
    """Return ``(is_injection, status)``. Never raises.

    status is "ok" when a real comparison was performed, "unavailable"
    otherwise. The caller folds "unavailable" in as a zero-weight signal, so
    band and score are unchanged — never "clean" (C5 + C6).
    """
    try:
        corpus = load_corpus(corpus_path)
        if not corpus:
            return False, "unavailable"
        spans = select_spans(markdown, max_spans)
        if not spans:
            return False, "unavailable"

        client = _get_client(base_url, timeout, ssl_ca_bundle)
        # httpx.Timeout bounds each phase (connect/read/...) separately, so a
        # trickling endpoint could hold the request far past `timeout`. The
        # outer wait_for bounds the whole call.
        response = await asyncio.wait_for(
            client.post(
                f"{base_url.rstrip('/')}/api/embed",
                json={"model": corpus.get("model") or "nomic-embed-text", "input": spans},
            ),
            timeout,
        )
        if response.status_code != 200:
            return False, "unavailable"
        # Ollama 0.15.2 returns the PLURAL key "embeddings".
        embeddings = response.json().get("embeddings")
        if not isinstance(embeddings, list) or not embeddings:
            return False, "unavailable"

        # CPU-bound; keep it off the event loop.
        best = await asyncio.to_thread(_best_similarity, embeddings, corpus["vectors"])
        return best >= threshold, "ok"
    except Exception:
        # Deliberately broad. An exception escaping here would skip the
        # X-Injection-Blocked header and the mfa-injection log, failing the
        # observability requirement even though it would fail closed (C5).
        return False, "unavailable"

