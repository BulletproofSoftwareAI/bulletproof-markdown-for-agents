# Briefing Document: bulletproof-markdown-for-agents 1.2.1

This document describes bulletproof-markdown-for-agents 1.2.1, released 2026-12-21, public at github.com/BulletproofSoftwareAI/bulletproof-markdown-for-agents, open for anyone to install.

## What it is

A small service that gives AI agents clean Markdown instead of raw HTML. The agent asks for an address; the service fetches the page or document, checks the text for prompt injection (hidden instructions for the agent) and returns Markdown. It also converts PDF, DOCX, PPTX and XLSX files.

## How it works

1. The service checks the address and fetches it. Only public addresses are allowed.
2. If the site offers Markdown itself, that is used. Otherwise the HTML is converted. Pages that need JavaScript are opened in a headless browser.
3. Documents are converted in a separate, short-lived process without network access.
4. The text is scanned for prompt injection.
5. The result is wrapped in an envelope that marks it as untrusted content.

## What the scan does

- Hostile: the page is blocked with HTTP 403 and an empty body.
- Suspicious: the page is returned and marked `untrusted: true`.
- Nothing found: the page is returned as Markdown.

By default, untrusted content is wrapped in an envelope with a new random number in every answer, so a page cannot fake the end of the envelope.

## How it protects your network

Every fetch checks the address first. Local, private and cloud metadata addresses are refused, and only the checked address is called. Redirects are checked again. The headless browser goes through the same guard.

## What is new in 1.2.0 and 1.2.1

- Logs no longer show the query part of an address or a password in it.
- An address with a user name and password in it is refused with HTTP 400.
- `X-Forwarded-Host` must be a host and an optional port.
- `GET /health` uses the suite's common format, `health/v1`. It can now say `degraded` or `down`; before, it always said `ok`.
- Security update of the library `lxml-html-clean`.

## Install

```
git clone https://github.com/BulletproofSoftwareAI/bulletproof-markdown-for-agents.git
cd bulletproof-markdown-for-agents
docker compose up -d
curl -s http://127.0.0.1:8090/https://example.com/
```

The published image is pulled, pinned by digest. Port 8090 is open only on this computer.

## Known limits

- No detector finds every prompt injection. Keep treating web content as data, not as instructions.
- Only PDF, DOCX, PPTX and XLSX are converted. Files with macros and old Office files are refused.
- Hosts that you list as trusted are not scanned in header mode, and neither is your own site in sidecar mode.
