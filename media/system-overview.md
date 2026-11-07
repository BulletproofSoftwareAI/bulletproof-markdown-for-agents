# Technical Specifications Report: bulletproof-markdown-for-agents

> **1.1:** this briefing was generated for 1.0 (HTML only) and is kept as a historical record; the deck and the
> video in this folder have not been regenerated. 1.1 adds prompt-injection detection, the untrusted-content
> envelope and PDF/DOCX/PPTX/XLSX conversion (`DOC_CONVERSION`, on by default, only while injection detection is
> on). A few statements were corrected to the 1.1 code; the page does not cover every 1.1 feature. The
> [README](../README.md), [CONFIGURATION.md](../docs/CONFIGURATION.md) and [DEPLOYMENT.md](../docs/DEPLOYMENT.md)
> are the complete references; where they differ from this page, they win.

## 1. System Overview and Core Purpose

**bulletproof-markdown-for-agents** is a specialized, self-hosted HTTP proxy designed to act as a content-negotiation layer between AI agents and the web. Its primary value proposition is the transformation of verbose HTML into clean, structured Markdown, significantly reducing token counts and removing non-essential "chrome" (navigation, ads, boilerplate) that often degrades agentic reasoning.

The system is architected as a stateless FastAPI application. It is designed for high-fidelity extraction while maintaining a minimal operational footprint.

### Scope and Boundaries
To ensure security and performance, the following constraints are intentionally baked into the design:
*   **No Model Context Protocol (MCP):** The service is a standard HTTP application; it does not implement MCP tools or lifecycle management.
*   **No Persistence:** The service maintains an in-process cache only. There is no database; state is volatile and cleared upon container restart.
*   **No Built-in Authentication:** Access control is the responsibility of the operator. The service should be deployed behind a secure gateway or reverse proxy (e.g., Nginx, Authelia) for production use.

## 2. The Conversion Pipeline

For web pages the service uses a three-stage pipeline to generate Markdown; document URLs (PDF, DOCX, PPTX, XLSX) take a separate conversion path and are reported as `x-markdown-source: document`. Each stage is progressively more resource-intensive, ensuring the most efficient path is taken for every request.

### The Three-Stage Logic
1.  **Stage 1: Native Markdown:** The service initially attempts to fetch content with an `Accept: text/markdown` header. If the origin server natively supports Markdown, the service skips conversion; in 1.1 that Markdown still passes through the injection scan and the untrusted-content envelope (with `INJECTION_DETECTION` on, the default).
2.  **Stage 2: Static Extraction:** If native content is unavailable, the service fetches the HTML and processes it using the `trafilatura` library. This provides rapid, static HTML-to-Markdown conversion suitable for the majority of article-based content.
3.  **Stage 3: Headless Rendering:** If static extraction yields content below the `MIN_CONTENT_TOKENS` threshold (default: 30), the service falls back to a Playwright-managed headless Chromium instance. This allows the service to render JavaScript-heavy Single Page Applications (SPAs) before re-attempting extraction.

### Architectural Concurrency Controls
To prevent resource exhaustion, the service implements a **concurrency semaphore** in the code that caps simultaneous Playwright renders to **3**. This is a critical limit for DevOps planning; scaling beyond this requires horizontal container replicas.

### Core Technical Dependencies
| Dependency | Role in Pipeline |
| :--- | :--- |
| **FastAPI** | Web framework and request routing. |
| **Uvicorn** | ASGI server; handles incoming connections (single-worker mode). |
| **HTTPX** | Async HTTP client used for upstream fetches and native Markdown requests. |
| **Trafilatura** | Core static content extraction and HTML-to-Markdown conversion. |
| **Playwright** | Manages the headless Chromium instance for the rendering fallback stage. |

## 3. Request and Integration Modes

The service supports three distinct integration patterns to accommodate various infrastructure requirements.

### Integration Patterns
*   **Mode 1: URL-path Proxy:** The target URL is supplied directly in the request path (e.g., `GET /https://example.com/page`) or via the `/md?url=` query parameter. In this mode, **query strings are preserved**, and the system attempts a Stage 1 native Markdown request before conversion.
*   **Mode 2: Header Proxy:** Designed for Nginx content-negotiation, the target URL is provided in the `X-Original-URL` header. This mode skips the native Markdown attempt and proceeds directly to HTML conversion.
*   **Mode 3: Sidecar Mode:** Triggered by setting the `ORIGIN_BACKEND` environment variable. The request path is **appended** to the backend URL, fetched, and converted. This mode also skips native Markdown attempts.

### Response Metadata and Headers
The service returns `text/markdown; charset=utf-8` and prepends **YAML frontmatter** (extracted from the `<title>` and `<description>` tags). Responses include the following headers:
*   **`x-markdown-source`**: Indicates the method used (`native`, `converted`, `rendered`, or `document`).
*   **`x-markdown-tokens`**: Estimated token count of the returned Markdown.
*   **`x-cache`**: `HIT` or `MISS` (non-shared, per-container cache).
*   **`content-signal`**: Usage signal (default: `ai-train=yes, search=yes, ai-input=yes`).
*   **`x-converted-by`**: Always set to `markdown-for-agents/1.0`.
*   **`vary: accept`**: Crucial for ensuring downstream caches do not serve Markdown to standard browsers or vice-versa.

## 4. Security Posture and SSRF Protections

Given its role as a proxy fetching arbitrary URLs, the service implements a "Security by Design" posture focused on preventing Server-Side Request Forgery (SSRF).

### Defense-in-Depth
*   **URL and Scheme Validation:** Only `http` and `https` schemes are permitted. 
*   **DNS-Resolution Filtering:** Hostnames are resolved before connection. The service rejects any IP mapping to loopback, RFC1918 (private), link-local (e.g., 169.254.0.0/16 cloud metadata), or IPv6 equivalents.
*   **SSRFSafeTransport:** To defeat DNS-rebinding attacks, the service utilizes a custom transport that re-validates the resolved IP at the exact moment of TCP connection.
*   **Sub-resource Filtering:** Within the Playwright/Chromium environment, every sub-request (CSS, JS, images) is intercepted and validated against the same SSRF ruleset.

### Response Discipline
The service enforces a strict "no-tunneling" policy. Upstream non-200 statuses are never proxied, and neither are content types other than HTML and the supported documents (PDF, DOCX, PPTX, XLSX, converted while `DOC_CONVERSION` is on). Instead, the service returns a generic, plain-text error. YAML frontmatter values are sanitized to prevent frontmatter injection.

## 5. Deployment and Configuration

The service is packaged as a Docker image and runs as a non-root user (`mfa`). It follows a stateless scaling model.

### Environment Configuration
| Variable | Default | Impact |
| :--- | :--- | :--- |
| `ORIGIN_BACKEND` | unset | Base URL for Sidecar Mode. |
| `MAX_HTML_BYTES` | 5,000,000 | Maximum upstream HTML size before rejection (413). |
| `REQUEST_TIMEOUT` | 15 (s) | Timeout for initial HTTPX upstream fetches. |
| `CONTENT_SIGNAL` | `ai-train=yes, search=yes, ai-input=yes` | Value of the `content-signal` response header. |
| `PLAYWRIGHT_ENABLED` | true | Enables/disables the Stage 3 headless fallback. |
| `PLAYWRIGHT_TIMEOUT` | 20,000 (ms) | Navigation timeout for the Chromium renderer. |
| `MIN_CONTENT_TOKENS` | 30 | Trigger for Playwright fallback if extraction is sparse. |
| `RATE_LIMIT_REQUESTS`| 60 | Requests allowed per sliding window. |
| `CACHE_MAX_SIZE` | 1,000 | Max entries in the non-shared, in-process cache. |

### Scaling and Resource Allocation
The application uses a **single Uvicorn worker**. To scale for high-throughput environments, operators must deploy **multiple container replicas** behind a load balancer. Note that the in-process cache and rate-limiting tables are **independent per container**.

**Standard Resource Limits:**
*   **Memory:** 2 GB (`docker-compose.yml` `deploy.resources.limits.memory: 2G`)
*   **CPU:** 1.5 units
*   **Shared Memory (`shm_size`):** 256 MB (strictly required for Chromium stability).

## 6. Operations and Monitoring

### Operational Endpoints
*   **`/health`**: Returns the liveness status and browser state (`active`, `failed`, or `disabled`).
*   **`/stats`**: Provides a JSON snapshot of metrics, including cache hit rates, average latency, and error counts.

### Troubleshooting Quick-Reference
| Status/Issue | Likely Cause | Recommended Fix |
| :--- | :--- | :--- |
| **403 Forbidden** | SSRF block or invalid scheme (text body), or (1.1) content blocked by prompt-injection detection (empty body and an `X-Injection-Blocked` header). | Ensure the target is not a private IP or cloud metadata URL; for an injection block, see the `X-Injection-Blocked` reason in the README's response-headers table. |
| **504 Timeout** | Slow origin or nested timeouts. | Ensure client-side timeout > `ORIGIN_DEADLINE` + `PLAYWRIGHT_TIMEOUT` (more than 50 s with the defaults) for pages, and more than 90 s for documents. |
| **Health: failed** | Playwright instability. | Confirm `shm_size: 256m` and presence of system libraries. |
| **429 Too Many** | Rate limit hit. | Raise `RATE_LIMIT_REQUESTS` or handle at gateway. |

### Operator Responsibilities
*   **Gateway Authentication:** The service is host-local by design. Production deployments must provide an external authentication layer.
*   **Rate-Limit Granularity:** The service defaults to limiting by the immediate client IP. If deployed behind Nginx, rate-limiting should be enforced at the gateway for per-user fairness.
*   **Egress Filtering:** Implement host-level firewall rules to restrict outbound traffic if your security posture requires absolute control over target destinations.