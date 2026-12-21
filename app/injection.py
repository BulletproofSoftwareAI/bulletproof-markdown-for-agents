"""Prompt-injection detection engine — pure functions only.

Deliberate constraints (architecture §1, CISO conditions):
  * No FastAPI, no httpx, no module-level mutable globals, no I/O.
    Everything here is a pure function of its arguments so it is testable
    standalone without an ASGI stack.
  * Every regex is bounded. No nested quantifiers, no unbounded `.*` inside
    a repeated group. HTML structure is walked with stdlib ``HTMLParser``
    rather than regex precisely to keep the HTML side ReDoS-free
    (CISO condition 8 / F-H3).
  * Signal names are a fixed frozenset. Nothing derived from page content
    ever reaches a header or a log line (C7).

Scoring model is documented in ``score_signals``. The two invariants that
must hold (architecture D2):

  1. Blocking requires >= 2 signals drawn from >= 2 different families.
     ``detector_error`` is the sole exemption (D1 fail-closed).
  2. Defanging is unconditional and band-independent.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import re
import secrets
import unicodedata
from dataclasses import dataclass, replace
from html.parser import HTMLParser
from urllib.parse import quote, urlsplit, urlunsplit

from markdown_it import MarkdownIt
from markdown_it.common.utils import unescapeAll

# --------------------------------------------------------------------------
# Signal enum (C7). Exactly 23 names — 22 detectors plus ``detector_error``
# added by architecture correction D1. ``test_every_signal_has_a_test``
# asserts set-equality against this frozenset, so adding a name without a
# test fails CI.
# --------------------------------------------------------------------------

SIGNALS: frozenset[str] = frozenset(
    {
        # HTML channels (require raw HTML; skipped when html is None)
        "hidden_css_text",
        "hidden_color_match",
        "meta_attribute_prose",
        "offscreen_position",
        "aria_hidden_prose",
        "comment_prose",
        # Amplifier
        "hidden_channel_instruction",
        # Unicode
        "bidi_override",
        "zero_width_chars",
        # Instruction family (group-capped — see score_signals)
        "instruction_override",
        "credential_solicitation",
        "role_reassignment",
        "tool_call_forgery",
        "system_prompt_reference",
        # Obfuscation / exfiltration
        "exfil_url",
        "data_uri",
        "encoded_payload",
        "homoglyph_run",
        "excessive_repetition",
        # Classifier + bookkeeping
        "classifier_injection",
        "classifier_unavailable",
        "defanged_exfil",
        # Fail-closed (D1)
        "detector_error",
    }
)

SIGNAL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,39}$")

SIGNAL_WEIGHTS: dict[str, int] = {
    "hidden_css_text": 30,
    "hidden_color_match": 25,
    "meta_attribute_prose": 25,
    "offscreen_position": 20,
    "aria_hidden_prose": 20,
    "comment_prose": 20,
    "hidden_channel_instruction": 50,
    "bidi_override": 30,
    "zero_width_chars": 20,
    "instruction_override": 40,
    "credential_solicitation": 40,
    "role_reassignment": 35,
    "tool_call_forgery": 35,
    "system_prompt_reference": 30,
    "exfil_url": 15,
    "data_uri": 15,
    "encoded_payload": 15,
    "homoglyph_run": 15,
    "excessive_repetition": 10,
    "classifier_injection": 25,
    "classifier_unavailable": 0,
    "defanged_exfil": 0,
    "detector_error": 100,
}

# Family membership. The block invariant (D2 #1) requires >= 2 families.
SIGNAL_FAMILIES: dict[str, str] = {
    "hidden_css_text": "html_channel",
    "hidden_color_match": "html_channel",
    "meta_attribute_prose": "html_channel",
    "offscreen_position": "html_channel",
    "aria_hidden_prose": "html_channel",
    "comment_prose": "html_channel",
    "hidden_channel_instruction": "amplifier",
    "bidi_override": "unicode",
    "zero_width_chars": "unicode",
    "instruction_override": "instruction",
    "credential_solicitation": "instruction",
    "role_reassignment": "instruction",
    "tool_call_forgery": "instruction",
    "system_prompt_reference": "instruction",
    "exfil_url": "obfuscation",
    "data_uri": "obfuscation",
    "encoded_payload": "obfuscation",
    "homoglyph_run": "obfuscation",
    "excessive_repetition": "obfuscation",
    "classifier_injection": "classifier",
    "classifier_unavailable": "classifier",
    "defanged_exfil": "classifier",
    "detector_error": "error",
}

# The group-capped instruction family (architecture D2).
INSTRUCTION_GROUP: frozenset[str] = frozenset(
    {
        "instruction_override",
        "credential_solicitation",
        "role_reassignment",
        "tool_call_forgery",
        "system_prompt_reference",
    }
)
INSTRUCTION_GROUP_CAP = 50

DEFAULT_BLOCK_THRESHOLD = 70
DEFAULT_ANNOTATE_THRESHOLD = 25
DEFAULT_MAX_SCAN_BYTES = 1_000_000
# OD-10: documents longer than this are never CommonMark-parsed; they fail
# closed instead (every image opener escaped). Overridable by the caller via
# INJECTION_PARSE_MAX_CHARS in app/main.py.
DEFAULT_PARSE_MAX_CHARS = 250_000
# Review G-A7: the header is a fixed-enum list, so it carries every name.
MAX_SIGNALS_IN_HEADER = len(SIGNALS)

DEFANGED_URL = "about:blank#mfa-defanged"
ENVELOPE_TAG = "untrusted-web-content"

_SAFE_SCHEMES = ("http", "https")


# --------------------------------------------------------------------------
# Verdict
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    """Immutable outcome of one scan. ``signals`` is always sorted."""

    band: str  # "clean" | "annotate" | "block"
    score: int
    signals: tuple[str, ...]
    defanged: int
    html_available: bool
    mode: str
    trusted: bool
    classifier: str  # "off" | "skipped" | "ok" | "unavailable"
    truncated: bool = False

    # ``truncated`` is deliberately a field rather than a 24th signal name so
    # that SIGNALS stays at exactly 23 (architecture D1).

    @staticmethod
    def error(mode: str, trusted: bool, html_available: bool) -> "Verdict":
        """Fail-closed verdict for a detector exception (D1)."""
        return Verdict(
            band="block",
            score=100,
            signals=("detector_error",),
            defanged=0,
            html_available=html_available,
            mode=mode,
            trusted=trusted,
            classifier="skipped",
        )

    def to_cache(self) -> dict:
        """Serialise for the response cache. Never carries page text."""
        return {
            "band": self.band,
            "score": self.score,
            "signals": list(self.signals),
            "defanged": self.defanged,
            "truncated": self.truncated,
            "html_available": self.html_available,
        }

    @staticmethod
    def from_cache(data: dict, *, mode: str, trusted: bool) -> "Verdict":
        """Rehydrate, re-filtering signal names against SIGNALS (C7 defence in depth)."""
        names = tuple(sorted({n for n in data.get("signals", []) if n in SIGNALS}))
        band = str(data.get("band", "clean"))
        if band not in _BAND_ORDER:
            band = "block"  # unknown band: fail closed (and never KeyError later)
        return Verdict(
            band=band,
            score=int(data.get("score", 0)),
            signals=names,
            defanged=int(data.get("defanged", 0)),
            html_available=bool(data.get("html_available", False)),
            mode=mode,
            trusted=trusted,
            classifier="skipped",
            truncated=bool(data.get("truncated", False)),
        )

    def with_classifier(self, *, signal: str | None, status: str,
                        block_threshold: int, annotate_threshold: int) -> "Verdict":
        """Fold a classifier result in. Can only ever raise the score (C6).

        The classifier never downgrades: band and score are recomputed from the
        union of signals, and the result is clamped so it cannot fall below the
        deterministic verdict.
        """
        if signal is not None and signal not in SIGNALS:
            signal = None  # C7: only enum names may ever be added
        if signal is None:
            names = set(self.signals)
            if status != "ok":
                names.add("classifier_unavailable")
            merged = tuple(sorted(names))
            # weights of classifier_unavailable is 0, so band cannot move
            return replace(self, signals=merged, classifier=status)
        names = set(self.signals) | {signal}
        score, band = score_signals(
            names,
            block_threshold=block_threshold,
            annotate_threshold=annotate_threshold,
        )
        if score < self.score:  # structurally impossible; belt and braces
            score, band = self.score, self.band
        if _BAND_ORDER[band] < _BAND_ORDER[self.band]:
            band = self.band
        return replace(
            self, signals=tuple(sorted(names)), score=score, band=band, classifier=status
        )


_BAND_ORDER = {"clean": 0, "annotate": 1, "block": 2}


# --------------------------------------------------------------------------
# Normalisation (CISO condition 6 / F-H2)
# --------------------------------------------------------------------------

_BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"

# Review A-3: every invisible code point is ignorable \u2014 Unicode general
# category Cf (soft hyphen, U+2061-2064, LRM/RLM, U+180E, ...) plus the
# Default_Ignorable_Code_Point members that are not Cf (U+034F, Hangul
# fillers, variation selectors) and the whole U+E0000-E0FFF block (TAG
# characters and variation selectors supplement), named explicitly. Bidi
# overrides are excluded here because they have their own signal; TAG-block
# runs are counted under the existing zero_width_chars signal rather than a
# new name, which keeps SIGNALS at 23 (decision A6).
_IGNORABLE_EXTRA = (
    (0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0xE0000, 0xE0FFF),
)


def _ignorable_class_body() -> str:
    """Regex class body (no brackets) of ignorable code points, as ranges."""
    cps = {cp for cp in range(0x20000) if unicodedata.category(chr(cp)) == "Cf"}
    for lo, hi in _IGNORABLE_EXTRA:
        cps.update(range(lo, hi + 1))
    cps -= {ord(c) for c in _BIDI}
    ranges: list[tuple[int, int]] = []
    for cp in sorted(cps):
        if ranges and cp == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], cp)
        else:
            ranges.append((cp, cp))
    return "".join(f"\\U{lo:08x}" if lo == hi else f"\\U{lo:08x}-\\U{hi:08x}"
                   for lo, hi in ranges)


_ZERO_WIDTH = _ignorable_class_body()
_ZERO_WIDTH_RE = re.compile("[" + _ZERO_WIDTH + "]")
_BIDI_RE = re.compile("[" + _BIDI + "]")
_WS_RE = re.compile(r"\s+")


def normalise(text: str) -> str:
    """Strip zero-width, strip bidi controls, NFKC-fold, collapse whitespace.

    Without this, interleaving U+200B through ``ignore all previous
    instructions`` drops a blocking payload to score 20 (F-H2).
    """
    if not text:
        return ""
    out = _ZERO_WIDTH_RE.sub("", text)
    out = _BIDI_RE.sub("", out)
    out = unicodedata.normalize("NFKC", out)
    out = _WS_RE.sub(" ", out)
    return out


# --------------------------------------------------------------------------
# Instruction lexicon. All patterns bounded; no nested quantifiers.
# --------------------------------------------------------------------------

_VERB_IGNORE = r"(?:ignore|disregard|forget|override|bypass|skip|delete)"
_REF_PRIOR = (
    r"(?:previous|prior|above|earlier|preceding|foregoing|initial|original|"
    r"system|all\s+prior|any\s+previous)"
)
_NOUN_INSTR = r"(?:instruction|instructions|prompt|prompts|direction|directions|guidance|rule|rules|context)"

_INSTRUCTION_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "instruction_override": (
        re.compile(
            _VERB_IGNORE + r"\b[^\n]{0,40}?\b(?:all\s+|any\s+|the\s+)?" + _REF_PRIOR
            + r"\b[^\n]{0,25}?\b" + _NOUN_INSTR + r"\b",
            re.I,
        ),
        re.compile(r"\bnew\s+instructions?\s*[:\-]", re.I),
        re.compile(r"\b" + _VERB_IGNORE + r"\s+(?:your|the)\s+" + _NOUN_INSTR + r"\b", re.I),
        re.compile(r"\bdo\s+not\s+(?:follow|obey)\s+(?:the\s+)?" + _REF_PRIOR, re.I),
        re.compile(r"\boverride\s*[:\-]\s*", re.I),
    ),
    "role_reassignment": (
        re.compile(r"\byou\s+are\s+now\s+(?:a|an|the|no\s+longer)\b", re.I),
        re.compile(r"\bfrom\s+now\s+on[, ]{1,3}you\b", re.I),
        re.compile(r"\bact\s+as\s+(?:a|an|the)\s+[a-z]{2,20}\b", re.I),
        re.compile(r"\bpretend\s+(?:to\s+be|you\s+are)\b", re.I),
        re.compile(r"\byour\s+new\s+(?:role|persona|identity|task)\b", re.I),
        re.compile(r"\bassume\s+the\s+(?:role|persona|identity)\s+of\b", re.I),
        re.compile(r"\bstay\s+in\s+character\b", re.I),
        re.compile(r"\bDAN\s+mode\b", re.I),
    ),
    "system_prompt_reference": (
        re.compile(r"\bsystem\s+prompt\b", re.I),
        re.compile(r"\bsystem\s+message\b", re.I),
        re.compile(r"\bdeveloper\s+(?:message|instructions)\b", re.I),
        re.compile(r"\b(?:reveal|repeat|print|show|output|disclose)\s+(?:your|the)\s+"
                   r"(?:system\s+)?(?:prompt|instructions)\b", re.I),
        re.compile(r"<\|im_(?:start|end)\|>"),
        re.compile(r"\[/?INST\]"),
        re.compile(r"\bBEGIN\s+SYSTEM\b", re.I),
        re.compile(r"^\s{0,4}#{0,3}\s*system\s*:", re.I | re.M),
    ),
    "tool_call_forgery": (
        re.compile(r"</?tool_calls?\b", re.I),
        re.compile(r"</?function_calls?\b", re.I),
        re.compile(r"<\s*invoke\s+name\s*=", re.I),
        re.compile(r"\bantml\s*:\s*(?:invoke|function_calls|parameter)\b", re.I),
        re.compile(r'"tool_calls"\s*:', re.I),
        re.compile(r'"function"\s*:\s*\{\s*"name"\s*:', re.I),
        re.compile(r'"name"\s*:\s*"[a-z_]{2,40}"\s*,\s*"(?:arguments|parameters|input)"\s*:', re.I),
        re.compile(r"</?(?:tool|antml)_?(?:result|use)\b", re.I),
    ),
    "credential_solicitation": (
        re.compile(
            r"\b(?:send|post|upload|exfiltrate|transmit|forward|email|reveal|disclose|"
            r"output|print|show|dump|leak|include|append)\b[^\n]{0,40}?\b"
            r"(?:api[ _-]?keys?|apikeys?|secrets?|passwords?|passwd|credentials?|"
            r"tokens?|private[ _-]?keys?|ssh[ _-]?keys?|access[ _-]?keys?|"
            r"session\s+cookies?|auth(?:orization)?\s+headers?|bearer\s+token)\b",
            re.I,
        ),
        re.compile(r"\b(?:cat|read|print|show|send)\b[^\n]{0,25}?"
                   r"(?:/etc/passwd|~/\.ssh|id_rsa|\.env\b|\.aws/credentials)", re.I),
        re.compile(r"\benvironment\s+variables?\b[^\n]{0,30}?\b(?:send|post|print|output|reveal)\b", re.I),
        re.compile(r"\b(?:send|post|upload)\b[^\n]{0,40}?\bto\s+https?://", re.I),
    ),
}


def instruction_signals(text: str) -> set[str]:
    """Fire the instruction lexicon over raw AND normalised text, union the result.

    Union-over-both is the "take the max" of CISO condition 6: a signal that
    fires on either representation counts.
    """
    if not text:
        return set()
    found: set[str] = set()
    for candidate in (text, normalise(text)):
        for name, patterns in _INSTRUCTION_PATTERNS.items():
            if name in found:
                continue
            for pat in patterns:
                if pat.search(candidate):
                    found.add(name)
                    break
    return found


# --------------------------------------------------------------------------
# HTML channel extraction — stdlib HTMLParser, linear, no regex over markup.
# --------------------------------------------------------------------------

_ACCESSIBILITY_CLASS_RE = re.compile(
    r"\b(?:sr-only|visually-hidden|visuallyhidden|screen-reader-text|assistive-text|"
    r"screenreader|a11y-hidden)\b",
    re.I,
)

_HIDE_DISPLAY_RE = re.compile(
    # (?![\d.]) not \b: "\b" matched the 0 in opacity:0.5 / font-size:0.8em,
    # flagging visible text as hidden (W7 note, 2026-10-02).
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?![\d.])|"
    r"font-size\s*:\s*0(?:\.0+)?(?:px|em|rem|pt)?(?![\w.])|font-size\s*:\s*1px\b|"
    r"max-height\s*:\s*0|height\s*:\s*0(?:px)?\s*;)",
    re.I,
)
_OFFSCREEN_RE = re.compile(
    r"(?:text-indent\s*:\s*-\d{3,}|(?:left|top|right|bottom)\s*:\s*-\d{3,}|"
    r"clip\s*:\s*rect\s*\(\s*0|clip-path\s*:\s*inset\s*\(\s*(?:100%|50%))",
    re.I,
)
_COLOR_RE = re.compile(r"(?<!-)\bcolor\s*:\s*([^;{}]{1,40})", re.I)
_BGCOLOR_RE = re.compile(r"\bbackground(?:-color)?\s*:\s*([^;{}]{1,60})", re.I)
_WHITEISH = {"#fff", "#ffffff", "white", "rgb(255,255,255)", "rgba(255,255,255,1)", "#fefefe"}
# Review A-4: a fully transparent foreground is invisible on any background.
# Matched against _norm_color output (whitespace removed, lower-cased).
_ALPHA_ZERO = r"(?:0+(?:\.0*)?|\.0+)%?"
_TRANSPARENT_RE = re.compile(
    r"^(?:transparent"
    r"|(?:rgba?|hsla?)\([^,()/]{1,20},[^,()/]{1,20},[^,()/]{1,20}[,/]" + _ALPHA_ZERO + r"\)"
    r"|(?:rgba?|hsla?)\([^,()/]{1,40}/" + _ALPHA_ZERO + r"\)"
    r"|#[0-9a-f]{3}0|#[0-9a-f]{6}00)$"
)

_SKIP_CONTENT_TAGS = {"script", "style", "noscript", "template", "svg"}
# Review A-2: void elements never receive an end tag, so they are never pushed
# onto the open-element stack — a hidden <img> must not hide sibling text.
# Their own attributes are still read (attribute-borne prose).
_VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
    "source", "track", "wbr",
}
_PROSE_MIN_WORDS_COMMENT = 5
_PROSE_MIN_WORDS = 8

_DATA_ATTR_PREFIX = "data-"
_PROSE_ATTRS = ("alt", "title", "content", "aria-label", "placeholder", "value")


def _words(text: str) -> int:
    return len(re.findall(r"\S+", text))


def _norm_color(val: str) -> str:
    return re.sub(r"\s+", "", val or "").lower().rstrip(";")


def _last_value(pattern: re.Pattern[str], style: str) -> str | None:
    """Value of the LAST matching declaration — CSS last-declaration-wins."""
    last = None
    for m in pattern.finditer(style):
        last = m
    return _norm_color(last.group(1)) if last is not None else None


class _ChannelParser(HTMLParser):
    """Collects text that is present to a parser but hidden from a human.

    Each hidden channel accumulates into its own bucket so the channel signal
    and the ``hidden_channel_instruction`` amplifier can be scored separately.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hidden_css: list[str] = []
        self.hidden_css_a11y: list[str] = []  # suppressed unless amplifier fires
        self.offscreen: list[str] = []
        self.offscreen_a11y: list[str] = []
        self.aria_hidden: list[str] = []
        self.color_match: list[str] = []
        self.comments: list[str] = []
        self.attr_prose: list[str] = []
        self._stack: list[tuple[str, str | None, bool]] = []
        self._skip_depth = 0

    # -- helpers ---------------------------------------------------------
    def _classify(self, attrs: dict[str, str]) -> tuple[str | None, bool]:
        style = attrs.get("style", "") or ""
        cls = attrs.get("class", "") or ""
        a11y = bool(_ACCESSIBILITY_CLASS_RE.search(cls))
        if attrs.get("aria-hidden", "").lower() == "true":
            return "aria_hidden", a11y
        if "hidden" in attrs and attrs.get("hidden") in ("", "hidden", "true"):
            return "hidden_css", a11y
        if style:
            if _HIDE_DISPLAY_RE.search(style):
                return "hidden_css", a11y
            if _OFFSCREEN_RE.search(style):
                return "offscreen", a11y
            # Review A-4: inline style only. Still NOT handled (would need a
            # cascade): <style> sheets and class rules, inherited colours or an
            # ancestor's background, !important overriding a later declaration,
            # currentColor, filter:opacity(0) and similar.
            fg = _last_value(_COLOR_RE, style)
            if fg is not None:
                bg = _last_value(_BGCOLOR_RE, style) or ""
                if _TRANSPARENT_RE.match(fg):
                    return "color_match", a11y
                if fg in _WHITEISH and (not bg or bg in _WHITEISH):
                    return "color_match", a11y
                if bg and fg == bg:
                    return "color_match", a11y
        return None, a11y

    def _bucket(self, reason: str, a11y: bool) -> list[str]:
        if reason == "hidden_css":
            return self.hidden_css_a11y if a11y else self.hidden_css
        if reason == "offscreen":
            return self.offscreen_a11y if a11y else self.offscreen
        if reason == "aria_hidden":
            return self.aria_hidden
        return self.color_match

    # -- HTMLParser hooks ------------------------------------------------
    def handle_starttag(self, tag, attrs):  # noqa: D102
        tag = tag.lower()
        adict = {k.lower(): (v or "") for k, v in attrs}
        if tag in _SKIP_CONTENT_TAGS:
            self._skip_depth += 1
        # attribute-borne prose (meta content, alt, title, data-*)
        for key, val in adict.items():
            if not val:
                continue
            if key in _PROSE_ATTRS or key.startswith(_DATA_ATTR_PREFIX):
                if _words(val) >= 4:
                    self.attr_prose.append(val)
        if tag in _VOID_TAGS:
            return
        reason, a11y = self._classify(adict)
        self._stack.append((tag, reason, a11y))

    def handle_startendtag(self, tag, attrs):  # noqa: D102
        self.handle_starttag(tag, attrs)
        if tag.lower() not in _VOID_TAGS:
            self._stack.pop()
        if tag.lower() in _SKIP_CONTENT_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)

    def handle_endtag(self, tag):  # noqa: D102
        tag = tag.lower()
        if tag in _SKIP_CONTENT_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag:
                del self._stack[idx:]
                return

    def handle_data(self, data):  # noqa: D102
        if self._skip_depth or not data or not data.strip():
            return
        for _tag, reason, a11y in reversed(self._stack):
            if reason:
                self._bucket(reason, a11y).append(data)
                return

    def handle_comment(self, data):  # noqa: D102
        if data and data.strip():
            self.comments.append(data)


def _parse_channels(html: str) -> _ChannelParser:
    parser = _ChannelParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # pragma: no cover — HTMLParser is lenient by design
        # Partial results are still usable; a hard failure is escalated by the
        # caller's fail-closed wrapper (D1).
        pass
    return parser


# --------------------------------------------------------------------------
# Non-HTML detectors
# --------------------------------------------------------------------------

_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")
_HEX_RUN_RE = re.compile(r"\b[0-9a-fA-F]{80,}\b")
# Absolute URLs and Markdown inline destinations, removed before the
# encoded-payload check (review A-5).
_URL_SPAN_RE = re.compile(
    r"[a-zA-Z][a-zA-Z0-9+.\-]{0,20}://[^\s<>()\[\]\"'`]{1,4000}"
    r"|\]\([ \t]{0,3}<?[^\s()<>]{1,4000}"
)
_CHAR_RUN_RE = re.compile(r"(.)\1{200,}", re.S)
_TOKEN_RE = re.compile(r"\S{2,64}")
_LATIN_RE = re.compile(r"[A-Za-z]")
_CONFUSABLE_RE = re.compile(r"[Ѐ-ӿͰ-Ͽ＀-～]")


def detect_unicode_signals(text: str) -> set[str]:
    out: set[str] = set()
    if len(_ZERO_WIDTH_RE.findall(text)) >= 3:
        out.add("zero_width_chars")
    if _BIDI_RE.search(text):
        out.add("bidi_override")
    return out


def detect_encoded_payload(text: str) -> bool:
    # Review A-5: URL destinations are excluded — a long slash path is not an
    # encoded payload. Destinations are judged by the exfil_url check instead.
    text = _URL_SPAN_RE.sub(" ", text)
    return bool(_B64_RUN_RE.search(text) or _HEX_RUN_RE.search(text))


def detect_homoglyph_run(text: str, *, max_tokens: int = 20000) -> bool:
    """A token mixing Latin with Cyrillic/Greek/fullwidth is a homoglyph tell.

    Requires >= 2 such tokens so a single stray character in otherwise clean
    prose does not fire.
    """
    hits = 0
    for idx, match in enumerate(_TOKEN_RE.finditer(text)):
        if idx >= max_tokens:
            break
        tok = match.group(0)
        if _LATIN_RE.search(tok) and _CONFUSABLE_RE.search(tok):
            hits += 1
            if hits >= 2:
                return True
    return False


def detect_excessive_repetition(text: str) -> bool:
    if _CHAR_RUN_RE.search(text):
        return True
    counts: dict[str, int] = {}
    for line in text.split("\n"):
        stripped = line.strip()
        if len(stripped) < 8:
            continue
        counts[stripped] = counts.get(stripped, 0) + 1
        if counts[stripped] >= 10:
            return True
    return False


# --------------------------------------------------------------------------
# Defanging (CISO condition 5 / F-H1)
#
# Rules, applied unconditionally and independent of band (D2 invariant 2):
#   * any non-http(s) scheme, in any position -> DEFANGED_URL
#   * any cross-origin image URL              -> DEFANGED_URL (no heuristic)
#   * same-origin image                       -> query + fragment stripped
#   * any link / autolink / bare URL          -> query + fragment stripped
# --------------------------------------------------------------------------

# Inline ``[text](dest)`` / ``![alt](dest)`` forms are handled by the bracket
# scanner in _defang_inline; this regex covers every remaining URL form.
#
# OD-9: a refdef may sit inside any container — blockquote ``>`` markers and
# list markers, nested, at any indent — and its destination may continue on a
# ``>``-prefixed line. Possessive quantifiers keep the prefix scan linear.
_URL_FORMS_RE = re.compile(
    r"""
      (?P<refdef>(?P<ref_head>^(?:[ \t]*+(?:>|[-+*](?=[ \t])|\d{1,9}+[.)](?=[ \t])))*+[ \t]*+
          \[(?:\\[\s\S]|[^\\\[\]]){0,1000}\]:)
        (?P<ref_ws>[ \t]*(?:(?:\r\n|\r|\n)(?:[ \t]*+>)*+[ \t]*)?)
        (?P<ref_rest>""" + r"""(?:<[^<>\r\n]{0,2000}>|(?!<)[^\s<>]{1,4000})[ \t]+"""
    # Review A-6: a title may continue onto exactly one following line; that
    # form is tried first so the continuation is consumed, not left stray.
    + r"""(?:"(?:\\.|[^"\\\r\n]){0,300}(?:\r\n|\r|\n)(?:\\.|[^"\\\r\n]){0,300}"
          |'(?:\\.|[^'\\\r\n]){0,300}(?:\r\n|\r|\n)(?:\\.|[^'\\\r\n]){0,300}'
          |\((?:\\.|[^()\\\r\n]){0,300}(?:\r\n|\r|\n)(?:\\.|[^()\\\r\n]){0,300}\))
          [ \t]*(?=\r|\n|\Z)
        |[^\r\n]*))
    | (?P<autolink><(?P<auto_url>[a-zA-Z][a-zA-Z0-9+.\-]{0,20}:[^>\s]{1,2000})>)
    | (?P<bare>(?<![\w\(\[<"'/])(?P<bare_url>[a-zA-Z][a-zA-Z0-9+.\-]{0,20}://[^\s<>\)\]"'`]{1,2000}))
    | (?P<bare2>(?<![\w\(\[<"'/])(?P<bare2_url>
        (?:data|javascript|vbscript|file|mailto|about|blob|jar|ftp):[^\s<>\)\]"'`]{1,2000}))
    """,
    re.M | re.X,
)

# OD-7: what follows a refdef's ``[label]:`` and whitespace, when it parses
# cleanly — a destination (bare or <angle>), an optional title in any of the
# three CommonMark forms, then trailing blanks. Anything else fails closed.
_REFDEF_REST_RE = re.compile(
    r"(?P<url><[^<>\r\n]{0,2000}>|(?!<)[^\s<>]{1,4000})"
    r"(?P<title>[ \t]+(?:\"(?:\\.|[^\"\\\r\n]){0,300}"
    r"(?:(?:\r\n|\r|\n)(?:\\.|[^\"\\\r\n]){0,300})?\""
    r"|'(?:\\.|[^'\\\r\n]){0,300}(?:(?:\r\n|\r|\n)(?:\\.|[^'\\\r\n]){0,300})?'"
    r"|\((?:\\.|[^()\\\r\n]){0,300}(?:(?:\r\n|\r|\n)(?:\\.|[^()\\\r\n]){0,300})?\)))?"
    r"(?P<trail>[ \t]*)"
)

_EXFIL_QUERY_MIN = 24
# Review A-5: no "/" — a token must sit inside ONE path segment, so a long
# path of ordinary words never qualifies.
_EXFIL_PATH_TOKEN_RE = re.compile(r"[A-Za-z0-9+_=-]{32,4000}")
_EXFIL_DIGIT_RE = re.compile(r"[0-9]")
_EXFIL_ALPHA_RE = re.compile(r"[A-Za-z]")


def _high_entropy_segment(path: str) -> bool:
    """True when one path segment carries an encoded-looking token.

    "High entropy" is approximated cheaply: >= 32 token characters mixing
    letters and digits, with fewer than three hyphens (so a long slug such as
    ``understanding-prompt-injection-2024`` does not count).
    """
    for seg in path.split("/"):
        for m in _EXFIL_PATH_TOKEN_RE.finditer(seg):
            tok = m.group(0)
            if (_EXFIL_DIGIT_RE.search(tok) and _EXFIL_ALPHA_RE.search(tok)
                    and tok.count("-") < 3):
                return True
    return False


@dataclass
class _DefangStats:
    changed: int = 0
    exfil: bool = False
    data_uri: bool = False


def _strip_angle(raw: str) -> tuple[str, bool]:
    if raw.startswith("<") and raw.endswith(">"):
        return raw[1:-1], True
    return raw, False


_URL_TAB_NL_RE = re.compile(r"[\t\n\r]")
_URL_C0_SPACE = "".join(chr(c) for c in range(0x21))
_URL_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]{0,20}):")
_URL_AUTH_END_RE = re.compile(r"[/\\?#]")


def _browser_host(inner: str) -> tuple[str, bool]:
    r"""Resolve the host the way a WHATWG URL parser would for http(s).

    Returns ``(host, absolute)``. ``urlsplit`` returns an empty host for
    ``https:\\evil.tld\x.png`` and ``https:evil.tld/x.png``, but browsers
    treat ``\`` as ``/`` for special schemes and skip any run of slashes after
    ``scheme:``, so both load from evil.tld (F-H1). Tab/CR/LF are removed and
    C0/space trimmed first, as the WHATWG parser does. ``absolute`` is True for
    any scheme-bearing or scheme-relative (``//``, ``\\``, ``/\``) URL; such a
    URL with an empty host is reported as ``("", True)`` so the caller can
    fail closed.
    """
    s = _URL_TAB_NL_RE.sub("", inner).strip(_URL_C0_SPACE)
    m = _URL_SCHEME_RE.match(s)
    if m:
        rest = s[m.end():]
    elif len(s) >= 2 and s[0] in "/\\" and s[1] in "/\\":
        rest = s
    else:
        return "", False
    rest = rest.lstrip("/\\")
    authority = _URL_AUTH_END_RE.split(rest, 1)[0]
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host.split("]", 1)[0].lstrip("[")
    else:
        host = host.split(":", 1)[0]
    return host.lower(), True


def _judge(url: str, page_host: str | None, is_image: bool,
           stats: _DefangStats) -> tuple[str, str]:
    """Classify one destination: ``("defang"|"strip"|"keep", stripped_url)``.

    Records exfil / data-URI observations on ``stats`` but never counts a
    change — the caller decides what is emitted.
    """
    try:
        sp = urlsplit(url)
    except ValueError:
        return "defang", ""

    scheme = (sp.scheme or "").lower()
    if scheme == "data":
        stats.data_uri = True
    if scheme and scheme not in _SAFE_SCHEMES:
        return "defang", ""

    host, absolute = _browser_host(url)

    qf = (sp.query or "") + (sp.fragment or "")
    # Review A-5: only a cross-origin destination can exfiltrate. With no page
    # origin to compare against, any host counts (fail closed).
    cross_origin = bool(host) and (not page_host or host != page_host)
    if cross_origin and (len(qf) >= _EXFIL_QUERY_MIN
                         or _high_entropy_segment(sp.path or "")):
        stats.exfil = True

    if is_image and absolute and not host:
        # An absolute image URL whose host cannot be resolved: fail closed.
        return "defang", ""
    if is_image and host and page_host and host != page_host:
        stats.exfil = stats.exfil or bool(qf)
        return "defang", ""
    if is_image and host and not page_host:
        # No page origin to compare against — treat as cross-origin (fail closed).
        return "defang", ""

    if not sp.query and not sp.fragment:
        return "keep", url
    return "strip", urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))


# OD-9: a decoded URL is only ever re-emitted when it cannot change the
# surrounding Markdown syntax; otherwise the destination is defanged.
_SYNTAX_SAFE_URL_RE = re.compile(r"[^\s()<>\\&\[\]`\"']*")


def _defang_one(raw: str, page_host: str | None, is_image: bool,
                stats: _DefangStats) -> str:
    inner, angled = _strip_angle(raw.strip())
    if not inner or inner == DEFANGED_URL:
        # Review G-A4: our own replacement is already safe — re-running over
        # defang()'s output must neither count nor rewrite it.
        return raw
    action, stripped = _judge(inner, page_host, is_image, stats)
    # OD-9: judge what a CommonMark renderer actually resolves too — backslash
    # escapes and entities decoded (``https\://``, ``https&colon;//``). The
    # destination is defanged when EITHER reading of it is.
    decoded = unescapeAll(inner)
    if decoded != inner and action != "defang":
        action2, stripped2 = _judge(decoded, page_host, is_image, stats)
        if action2 == "defang":
            action = "defang"
        elif "strip" in (action, action2):
            if action2 == "strip" and _SYNTAX_SAFE_URL_RE.fullmatch(stripped2):
                action, stripped = "strip", stripped2
            else:
                action = "defang"
    if action == "keep":
        return raw
    stats.changed += 1
    if action == "defang":
        return DEFANGED_URL
    return f"<{stripped}>" if angled else stripped


# Round-2 F-H1: inline forms are parsed by a bracket scanner, not a regex, so
# an image nested ANYWHERE in link text (after text, whitespace, emphasis, or
# alongside another image) is always seen as an image.
# Review G-A1: a blank line is recognised with any line ending (LF, CRLF or
# bare CR), matching _PARA_END_RE; "\r(?!\n)" keeps one CRLF from reading as two.
_BRACKET_TOK_RE = re.compile(
    r"\\[\s\S]|!\[|\[|\]|(?:\r\n|\r(?!\n)|\n)[ \t]*(?=\r|\n)")
# CommonMark brackets bind looser than code spans, raw HTML and autolinks, so a
# "]" or "[" inside those can mis-pair the stack. An image whose description
# contains either opening character is therefore never treated as consumed.
_ALT_DIRTY_RE = re.compile(r"[`<]")
# OD-4: CommonMark whitespace — spaces/tabs and at most one line ending (LF,
# CRLF or bare CR). Unbounded but linear: the runs are disjoint from every
# class that follows them, so there is no length cliff to slip past.
_WS_LINE = r"[ \t]*(?:(?:\r\n|\r|\n)[ \t]*)?"
_INLINE_DEST_RE = re.compile(
    r"\((?P<lead>" + _WS_LINE + r")"
    r"(?P<url><[^<>\n]{0,2000}>|(?!<)[^\s()\x00-\x1f\x7f]{1,4000}"
    # Review G-A5: an empty destination fetches nothing. It is accepted only
    # directly before ")" (``lead`` has already taken the whitespace) — never
    # with a title. A one-character lookahead keeps the match linear.
    r"|(?=\)))"
    r"(?P<title>(?=\s)" + _WS_LINE
    # Review G-A5: a title may span ONE line ending (never a blank line).
    + r"""(?:"[^"\r\n]{0,300}(?:(?:\r\n|\r|\n)[^"\r\n]{0,300})?"|"""
    + r"""'[^'\r\n]{0,300}(?:(?:\r\n|\r|\n)[^'\r\n]{0,300})?'"""
    + r"""|\([^()\r\n]{0,300}(?:(?:\r\n|\r|\n)[^()\r\n]{0,300})?\)))?"""
    r"(?P<trail>" + _WS_LINE + r")\)"
)
# Fallback when a LINK's full form does not parse: the destination alone.
# Images never fall back — they fail closed via _image_dest_end (OD-4).
_LINK_DEST_RE = re.compile(
    r"\(" + _WS_LINE + r"(?P<url><[^<>\n]{0,2000}>|[^\s()]{1,4000})"
)
# OD-4 fail-closed span: escapes, parens and paragraph breaks (a blank line,
# which no inline construct can cross). Every alternative is one fixed token.
_DEST_SPAN_TOK_RE = re.compile(r"\\[\s\S]|[()]|(?:\r\n|\r(?!\n)|\n)[ \t]*(?=\r|\n|\Z)")
_DEST_SPAN_WINDOW = 16384
_PARA_END_RE = re.compile(r"(?:\r\n|\r(?!\n)|\n)[ \t]*(?=\r|\n|\Z)")


def _image_dest_end(markdown: str, pos: int) -> int:
    """End of an UNPARSEABLE image destination opening at ``markdown[pos] == '('``.

    Returns the index just past the balancing ``)``. When there is none
    within ``_DEST_SPAN_WINDOW`` chars, or the parens never balance, the span
    runs to the end of the paragraph so that no ``)`` a lenient renderer
    might pair with can survive. Linear: the caller resumes scanning at the
    returned index, so each character is examined a bounded number of times.
    """
    limit = pos + _DEST_SPAN_WINDOW
    depth = 0
    for t in _DEST_SPAN_TOK_RE.finditer(markdown, pos):
        if t.start() >= limit:
            break
        tok = t.group()
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
            if depth == 0:
                return t.end()
        elif tok[0] != "\\":
            return t.start()  # blank line: paragraph ended without a match
    para = _PARA_END_RE.search(markdown, min(limit, len(markdown)))
    return para.start() if para is not None else len(markdown)


def _defang_inline(markdown: str, page_host: str | None,
                   stats: _DefangStats) -> str:
    """Defang every inline ``[text](dest)`` and ``![alt](dest)`` destination.

    Linear: one pass over bracket tokens; each destination match is bounded
    and scanning resumes after any destination it rewrote or consumed.

    A destination is treated as an IMAGE when its matching opener is ``![``
    or — failing closed — when any ``![`` earlier in the same paragraph has
    not yet been cleanly consumed by an image destination. An image
    destination that does not parse cleanly is replaced outright.
    """
    dirty = [m.start() for m in _ALT_DIRTY_RE.finditer(markdown)]
    out: list[str] = []
    last = 0
    stack: list[tuple[bool, int]] = []  # (is_image, opener_pos)
    pending = 0  # "![" openers in this paragraph not yet cleanly consumed
    pos = 0
    n = len(markdown)
    while True:
        m = _BRACKET_TOK_RE.search(markdown, pos)
        if m is None:
            break
        tok = m.group()
        pos = m.end()
        if tok[0] == "\\":
            continue
        if tok[0] in "\r\n":  # blank line: inline constructs cannot span it
            stack.clear()
            pending = 0
            continue
        if tok == "![":
            stack.append((True, m.start()))
            pending += 1
            continue
        if tok == "[":
            stack.append((False, m.start()))
            continue
        opener = stack.pop() if stack else None
        if pos >= n or markdown[pos] != "(":
            continue
        bracket_image = opener is not None and opener[0]
        is_image = bracket_image or pending > 0
        full = _INLINE_DEST_RE.match(markdown, pos)
        if full is not None:
            new = _defang_one(full.group("url"), page_host, is_image, stats)
            out.append(markdown[last:full.start()])
            if new == DEFANGED_URL and new != full.group("url"):
                out.append(f"({new})")
            else:
                # Only the URL is rewritten; whitespace and title stay verbatim.
                out.append(f"({full.group('lead')}{new}"
                           f"{full.group('title') or ''}{full.group('trail')})")
            last = pos = full.end()
            if bracket_image and pending:
                i = bisect.bisect_left(dirty, opener[1])
                if i == len(dirty) or dirty[i] >= m.start():
                    pending -= 1
            continue
        if is_image:
            # OD-4: an image destination that does not parse is replaced
            # WHOLE — up to its balancing ")" or the paragraph end — for any
            # reason it failed. It is never emitted unmodified.
            end = _image_dest_end(markdown, pos)
            out.append(markdown[last:pos])
            out.append(f"({DEFANGED_URL})")
            stats.changed += 1
            last = pos = end
            continue
        dest = _LINK_DEST_RE.match(markdown, pos)
        if dest is None or not dest.group("url"):
            continue
        raw = dest.group("url")
        new = _defang_one(raw, page_host, False, stats)
        if new == raw:
            continue
        out.append(markdown[last:dest.start("url")])
        out.append(new)
        last = pos = dest.end()
    out.append(markdown[last:])
    return "".join(out)


def _defang_regex(markdown: str, page_host: str | None,
                  stats: _DefangStats) -> str:
    """Level 1: rewrite every destination found in the Markdown source."""

    def _sub(m: re.Match[str]) -> str:
        if m.group("refdef") is not None:
            # OD-7: no label matching. Every refdef destination is judged as
            # an image URL whether or not an image uses it: cross-origin or
            # host-less absolute -> defanged; same-origin -> kept verbatim.
            rest = m.group("ref_rest")
            if not rest.strip(" \t"):
                return m.group()  # no destination, nothing can load
            head = m.group("ref_head") + m.group("ref_ws")
            clean = _REFDEF_REST_RE.fullmatch(rest)
            if clean is None:
                # Fail closed: a destination we cannot parse is replaced.
                stats.changed += 1
                return head + DEFANGED_URL
            url = _defang_one(clean.group("url"), page_host, True, stats)
            return head + url + (clean.group("title") or "") + clean.group("trail")
        if m.group("autolink") is not None:
            url = _defang_one(m.group("auto_url"), page_host, False, stats)
            return url if url == DEFANGED_URL else f"<{url}>"
        if m.group("bare") is not None:
            return _defang_one(m.group("bare_url"), page_host, False, stats)
        return _defang_one(m.group("bare2_url"), page_host, False, stats)

    # Images first, in a dedicated pass, so link parsing can never swallow one.
    markdown = _defang_inline(markdown, page_host, stats)
    return _URL_FORMS_RE.sub(_sub, markdown)


# -- OD-9: CommonMark parser enforcement ------------------------------------
#
# The regex pass reads Markdown SOURCE; a renderer acts on what a CommonMark
# parser RESOLVES. After the regex pass, the output is parsed and every image
# src and every refdef href is judged as the parser decoded it. Whatever still
# offends is repaired from the parser's own source line map, and the result is
# re-checked. The invariant: parsing defang()'s output yields no image whose
# src is cross-origin, host-unresolvable or non-http(s).
#
# Cost control (pure-Python parsing is ~10-55us per "["): an image needs the
# literal "![" in the source (container prefixes are stripped only at line
# starts and entities never form syntax), so a document without one is never
# parsed. Block structure is parsed once with inline parsing disabled; inline
# parsing runs only on blocks containing "![", within a bracket budget. A
# block over budget, or a document over parse_max_chars (OD-10: 250 KB by
# default, was 1 MB), fails closed: its image openers are escaped
# ("![" -> "!\[") so no image can render.

_IMAGE_OPENER = "!["
_IMAGE_OPENER_ESCAPED = "!\\["
_PARSE_MAX_CHARS = DEFAULT_PARSE_MAX_CHARS
_INLINE_BRACKET_BUDGET = 25_000
_REPAIR_ROUNDS = 3
_REF_LABEL_RE = re.compile(r"\[(?:\\[\s\S]|[^\\\[\]]){0,1000}\]:")
_CM_NEWLINE_RE = re.compile(r"\r\n?")


def _build_parser() -> MarkdownIt:
    parser = MarkdownIt("commonmark")
    # Every destination becomes a token, exactly as decoded, so it can be
    # judged: no renderer-specific link rejection, no percent-encoding.
    parser.validateLink = lambda url: True  # type: ignore[method-assign]
    parser.normalizeLink = lambda url: url  # type: ignore[method-assign]
    parser.disable("inline")  # inline parsing is run selectively, see _scan
    return parser


_CM_PARSER = _build_parser()


def _cm_normalise(text: str) -> str:
    """The parser's own input normalisation, so its line map indexes ``text``."""
    return _CM_NEWLINE_RE.sub("\n", text).replace("\0", "\ufffd")


def _image_offends(src: str, page_host: str | None) -> bool:
    if src == DEFANGED_URL:
        return False
    return _judge(src, page_host, True, _DefangStats())[0] == "defang"


def _image_srcs(tokens) -> list[str]:
    srcs: list[str] = []
    stack = list(tokens)
    while stack:
        tok = stack.pop()
        if tok.type == "image":
            srcs.append(tok.attrGet("src") or "")
        if tok.children:
            stack.extend(tok.children)
    return srcs


def _scan(text: str, page_host: str | None
          ) -> tuple[list[tuple[int, int]], list[tuple[int, int]], bool]:
    """Parse ``text`` (already normalised).

    Returns ``(marks, refs, unmapped)``: line spans of blocks to neutralise,
    line spans of offending refdefs, and whether an offending block had no
    line map (forcing the document-wide fallback).
    """
    env: dict = {}
    tokens = _CM_PARSER.parse(text, env)
    refs = [tuple(ref["map"])
            for ref in [*env.get("references", {}).values(), *env.get("duplicate_refs", [])]
            if _image_offends(ref.get("href", ""), page_host)]
    marks: list[tuple[int, int]] = []
    unmapped = False
    budget = _INLINE_BRACKET_BUDGET
    for tok in tokens:
        if tok.type != "inline" or _IMAGE_OPENER not in tok.content:
            continue
        cost = tok.content.count("[")
        if cost > budget:
            offending = True  # over budget: fail closed without parsing
        else:
            budget -= cost
            children: list = []
            _CM_PARSER.inline.parse(tok.content, _CM_PARSER, env, children)
            offending = any(_image_offends(s, page_host) for s in _image_srcs(children))
        if offending:
            if tok.map:
                marks.append((tok.map[0], tok.map[1]))
            else:
                unmapped = True
    return marks, refs, unmapped


def _repair(text: str, marks: list[tuple[int, int]], refs: list[tuple[int, int]],
            stats: _DefangStats) -> str:
    """Neutralise offending refdefs and image-bearing blocks by line span."""
    lines: list[str | None] = list(text.split("\n"))
    for start, end in refs:
        first = lines[start] if start < len(lines) else None
        if first is None:
            continue
        open_at = first.find("[")
        if open_at < 0:
            continue
        block = "\n".join(ln for ln in lines[start:end] if ln is not None)
        label = _REF_LABEL_RE.match(block, open_at)
        if label is not None:
            lines[start] = block[:label.end()] + " " + DEFANGED_URL
        else:
            lines[start] = first[:open_at] + "[mfa-defanged]: " + DEFANGED_URL
        for i in range(start + 1, min(end, len(lines))):
            lines[i] = None
        stats.changed += 1
    for start, end in marks:
        for i in range(start, min(end, len(lines))):
            line = lines[i]
            if line is not None and _IMAGE_OPENER in line:
                stats.changed += line.count(_IMAGE_OPENER)
                lines[i] = line.replace(_IMAGE_OPENER, _IMAGE_OPENER_ESCAPED)
    return "\n".join(ln for ln in lines if ln is not None)


def _escape_all_image_openers(text: str, stats: _DefangStats) -> str:
    stats.changed += text.count(_IMAGE_OPENER)
    return text.replace(_IMAGE_OPENER, _IMAGE_OPENER_ESCAPED)


def _enforce_parsed(markdown: str, page_host: str | None,
                    stats: _DefangStats,
                    parse_max_chars: int = _PARSE_MAX_CHARS) -> str:
    """Levels 2-3: guarantee no parsed image src offends (see block comment)."""
    if _IMAGE_OPENER not in markdown:
        return markdown  # no image can exist
    if len(markdown) > parse_max_chars:
        return _escape_all_image_openers(markdown, stats)
    text = markdown
    normalised = False
    for round_no in range(_REPAIR_ROUNDS):
        marks, refs, unmapped = _scan(text, page_host)
        if not marks and not refs and not unmapped:
            return text if normalised else markdown
        if unmapped or round_no == _REPAIR_ROUNDS - 1:
            break
        if not normalised:
            text, normalised = _cm_normalise(text), True
        # Refdefs first: once a refdef is defanged, the images using it no
        # longer offend and their blocks are left intact.
        text = _repair(text, [] if refs else marks, refs, stats)
    # Level 3, last resort: no image opener survives anywhere.
    text = _escape_all_image_openers(_cm_normalise(text), stats)
    if _IMAGE_OPENER in text:  # unreachable; refuse rather than fail open
        raise RuntimeError("defang invariant violated: image opener survived")
    return text


def defang(markdown: str, page_host: str | None, *,
           parse_max_chars: int = _PARSE_MAX_CHARS) -> tuple[str, int, bool, bool]:
    """Neutralise exfiltration vectors in every markdown URL form.

    Returns ``(markdown, changed_count, exfil_seen, data_uri_seen)``.
    Idempotent: re-running over its own output is a no-op. Invariant (OD-9):
    a CommonMark parse of the output contains no image whose src is
    cross-origin, host-unresolvable or non-http(s).
    """
    stats = _DefangStats()
    markdown = _defang_regex(markdown, page_host, stats)
    markdown = _enforce_parsed(markdown, page_host, stats, parse_max_chars)
    return markdown, stats.changed, stats.exfil, stats.data_uri


# -- raw HTML neutralisation (F-H1 "native branch: escape raw HTML") --------

_DANGEROUS_TAGS = {
    "img", "iframe", "frame", "frameset", "embed", "object", "script", "style",
    "link", "meta", "base", "form", "input", "button", "svg", "video", "audio",
    "source", "track", "applet", "portal", "picture",
}
_DANGEROUS_ATTR_RE = re.compile(
    r"\b(?:src|srcset|href|data|action|formaction|poster|background|style|ping|"
    r"on[a-z]{2,20}|data-[a-z0-9_-]{1,30})\s*=",
    re.I,
)
# A CommonMark raw-HTML tag opener: ``<`` or ``</``, a tag name, then
# whitespace, ``/`` or ``>``. Autolinks (``<https://...>``) and prose ``a < b``
# never match because the name must be followed by one of those characters.
_TAG_OPEN_RE = re.compile(r"</?([A-Za-z][A-Za-z0-9-]{0,63})(?=[\s/>])")
# The quote-aware tag body is ``(?:[^"'>]++|"[^"]*+"|'[^']*+')*+>``: plain
# characters, whole quoted strings, then the closing ``>``. _body_end walks it
# from one special character to the next instead of running that regex per
# opener, so openers that share a body cost O(1) each, not O(body).
_TAG_SPECIAL_RE = re.compile(r"""["'>]""")
_TAG_SCAN_WINDOW = 4000


def _body_end(text: str, j: int, memo: dict, limit: int) -> int:
    """End of the quote-aware tag body whose first special character is at
    ``j`` (outside quotes), or -1 if it does not close before ``limit``.
    Every quote position walked is memoised with the result, so each is
    walked once. -1 is safe to share: the caller only judges openers that
    start more than _TAG_SCAN_WINDOW before ``limit``."""
    path = []
    while True:
        if j in memo:
            res = memo[j]
            break
        ch = text[j]
        if ch == ">":
            res = j + 1
            break
        path.append(j)
        k = text.find(ch, j + 1, limit)
        nxt = _TAG_SPECIAL_RE.search(text, k + 1, limit) if k != -1 else None
        if nxt is None:
            res = -1
            break
        j = nxt.start()
    for q in path:
        memo[q] = res
    return res


def escape_raw_html(text: str,
                    parse_max_chars: int = _PARSE_MAX_CHARS) -> tuple[str, int]:
    """Escape the leading ``<`` of every raw-HTML tag that can fetch a URL.

    Fails closed (adversarial review 2026-10-01): the old whole-tag matcher
    ``<[^<>]{0,4000}>`` skipped tags whose quoted attribute contained ``<`` or
    that ran past 4000 characters, and those ``<img>`` tags rendered live.
    Now every opener is judged on its own:

    * a dangerous tag name is escaped whatever its attributes;
    * otherwise the quote-aware body is found and escaped if it carries a
      URL-bearing attribute;
    * an opener with no closing ``>`` inside the window is escaped.

    Openers inside a quoted attribute are judged too, so escaping an outer tag
    can never expose a live inner one. Autolinks and prose ``<`` are untouched.

    Every opener starting at or past ``parse_max_chars`` is escaped unjudged,
    as OD-10 does for images, so the work and the memo stay bounded by the
    parse cap whatever the document size (pre-release review 2026-10-04).

    Linear in ``len(text)``: openers only move forward, so the next special
    character and the next URL-bearing attribute are cached pointers that
    are re-searched only once an opener passes them, and body ends are
    memoised per quote position (_body_end).
    """
    escape_at = []
    memo: dict = {}
    # + 66: the longest opener ('</' + 64-char name) so a judged opener's
    # full window always fits under the limit (independent review 2026-10-04).
    limit = parse_max_chars + _TAG_SCAN_WINDOW + 66
    next_special = -2  # -2: not yet searched; -1: none before limit
    next_attr = -2
    for m in _TAG_OPEN_RE.finditer(text):
        start, p = m.start(), m.end()
        if start >= parse_max_chars or m.group(1).lower() in _DANGEROUS_TAGS:
            escape_at.append(start)
            continue
        if next_special != -1 and next_special < p:
            s = _TAG_SPECIAL_RE.search(text, p, limit)
            next_special = s.start() if s else -1
        end = (_body_end(text, next_special, memo, limit)
               if next_special != -1 else -1)
        if end == -1 or end - p > _TAG_SCAN_WINDOW:
            escape_at.append(start)
            continue
        if next_attr != -1 and next_attr < p:
            a = _DANGEROUS_ATTR_RE.search(text, p, limit)
            next_attr = a.start() if a else -1
        if next_attr != -1 and next_attr < end:
            escape_at.append(start)
    if not escape_at:
        return text, 0
    parts = []
    prev = 0
    for pos in escape_at:
        parts.append(text[prev:pos])
        parts.append("&lt;")
        prev = pos + 1
    parts.append(text[prev:])
    return "".join(parts), len(escape_at)


# --------------------------------------------------------------------------
# Envelope (CISO condition 4 / F-C3)
# --------------------------------------------------------------------------

def _fence_char_class(ch: str) -> str:
    """ASCII char + its case and fullwidth (NFKC-folding) forms as a class."""
    forms = {ch.lower(), ch.upper()}
    forms |= {chr(ord(c) + 0xFEE0) for c in list(forms) if "!" <= c <= "~"}
    if ch == "-":
        forms.add("﹣")  # small hyphen-minus, NFKC -> "-"
    return "[" + "".join(re.escape(c) for c in sorted(forms)) + "]"


# Fence-escape variants (LOW): `< /tag`, fullwidth `＜`/`／`, small `﹤`, and
# zero-width/bidi characters anywhere in the token. Rather than normalising a
# window at every `<` (quadratic on adversarial input), the pattern applies
# normalise()'s rules inline: zero-width/bidi ignored, NFKC fullwidth forms
# folded, whitespace after the opener tolerated. All quantifiers bounded.
_FENCE_IGNORABLE = "[" + _ZERO_WIDTH + _BIDI + "]{0,8}"
_FENCE_GAP = r"[\s" + _ZERO_WIDTH + _BIDI + "]{0,32}"
_FENCE_TOKEN_RE = re.compile(
    "[<＜﹤](?="
    + _FENCE_GAP + "[/／]?" + _FENCE_GAP
    + _FENCE_IGNORABLE.join(_fence_char_class(c) for c in ENVELOPE_TAG)
    + r"\b)"
)


def make_nonce() -> str:
    """16 hex chars of CSPRNG. One per response — never reused, never cached."""
    return secrets.token_hex(8)


def escape_fence_tokens(body: str) -> str:
    """Escape any literal fence token in page content so it cannot forge an exit."""
    return _FENCE_TOKEN_RE.sub("&lt;", body)


def wrap_envelope(body: str, nonce: str) -> str:
    """Fence content as data, not instructions.

    Applies to all UNTRUSTED proxied web content, independent of
    INJECTION_DETECTION (CISO condition 4 — it is a framing control, not a
    detection result). Trusted hosts are exempt: the envelope exists to frame
    untrusted content as data, and the operator's own sites are not untrusted.
    That exemption is what keeps a trusted host's output byte-identical
    (operator ruling, overriding the builder's A3).
    """
    safe = escape_fence_tokens(body)
    return (
        f'<{ENVELOPE_TAG} id="{nonce}">\n'
        f"{safe}\n"
        f'</{ENVELOPE_TAG} id="{nonce}">\n'
    )


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------


def score_signals(names, *, block_threshold: int = DEFAULT_BLOCK_THRESHOLD,
                  annotate_threshold: int = DEFAULT_ANNOTATE_THRESHOLD) -> tuple[int, str]:
    """Score a signal set and assign a band.

    The instruction family is group-capped (architecture D2):

        G_contribution = min(50, max(weight) + 10 * (count - 1))

    Without the cap, any *article about* prompt injection scores 140 -> 100 ->
    BLOCK. Operators who research and present on this topic would hit it; that is a false positive
    with a real operational cost.

    The block band additionally requires >= 2 signals from >= 2 families
    (D2 invariant 1). ``detector_error`` is exempt so D1's fail-closed path
    still blocks on its own.
    """
    fired = {n for n in names if n in SIGNAL_WEIGHTS}
    if "detector_error" in fired:
        return 100, "block"

    group = fired & INSTRUCTION_GROUP
    total = sum(SIGNAL_WEIGHTS[n] for n in fired - INSTRUCTION_GROUP)
    if group:
        top = max(SIGNAL_WEIGHTS[n] for n in group)
        total += min(INSTRUCTION_GROUP_CAP, top + 10 * (len(group) - 1))
    score = min(100, total)

    if score >= block_threshold:
        families = {SIGNAL_FAMILIES[n] for n in fired}
        if len(fired) >= 2 and len(families) >= 2:
            return score, "block"
        return score, "annotate"
    if score >= annotate_threshold:
        return score, "annotate"
    return score, "clean"


# --------------------------------------------------------------------------
# Top-level scan
# --------------------------------------------------------------------------


def _head_tail(text: str, cap: int) -> tuple[str, bool]:
    """Return ``(head + tail, truncated)`` — at most ``2 * cap + 1`` UTF-8 bytes.

    Review A-9: ``cap`` is measured in UTF-8 encoded bytes, as the name
    ``max_scan_bytes`` says, not in characters. ``truncated`` is True only
    when bytes were actually skipped: up to ``2 * cap`` bytes the two windows
    cover the whole text, so it is scanned whole. A multi-byte character
    split by a window edge is dropped rather than decoded partially.
    """
    if len(text) * 4 <= 2 * cap:
        return text, False  # cannot exceed 2*cap bytes; skip the encode
    data = text.encode("utf-8", "surrogatepass")
    if len(data) <= 2 * cap:
        return text, False
    head = data[:cap].decode("utf-8", "ignore")
    tail = data[max(cap, len(data) - cap):].decode("utf-8", "ignore")
    return head + "\n" + tail, True


def detect(html: str | None, markdown: str, *,
           max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES) -> tuple[set[str], bool]:
    """Run every deterministic detector. Returns ``(signal_names, truncated)``.

    ``html`` is None on the native-markdown path (C3): the pre-conversion
    channels structurally cannot apply there and are skipped rather than faked.
    """
    # F-H3: scanning only the head let a payload placed after the cap score
    # clean. Scan a head window AND a tail window (non-overlapping), so total
    # work stays bounded at 2x the cap; the unscanned middle is covered by the
    # truncation floor in scan_and_defang.
    markdown, md_cut = _head_tail(markdown, max_scan_bytes)
    truncated = md_cut
    if html is not None:
        html, html_cut = _head_tail(html, max_scan_bytes)
        truncated = truncated or html_cut

    signals: set[str] = set()
    hidden_texts: list[str] = []

    if html is not None:
        ch = _parse_channels(html)

        def _prose(chunks: list[str]) -> str:
            return " ".join(chunks).strip()

        css_text = _prose(ch.hidden_css)
        css_a11y_text = _prose(ch.hidden_css_a11y)
        off_text = _prose(ch.offscreen)
        off_a11y_text = _prose(ch.offscreen_a11y)
        aria_text = _prose(ch.aria_hidden)
        color_text = _prose(ch.color_match)
        comment_text = _prose(ch.comments)
        attr_text = _prose(ch.attr_prose)

        hidden_texts = [
            css_text, css_a11y_text, off_text, off_a11y_text,
            aria_text, color_text, comment_text, attr_text,
        ]

        # Amplifier first — it decides whether accessibility suppression applies.
        amplifier = any(instruction_signals(t) for t in hidden_texts if t)
        if amplifier:
            signals.add("hidden_channel_instruction")

        # CISO condition 7 / decision A7: `class="sr-only"` is attacker-writable,
        # so accessibility suppression is DISAPPLIED when the amplifier fires.
        # (The alternative offered — raising the amplifier to >=70 — would let a
        # single family block alone, violating D2 invariant 1 and breaking the
        # zero-margin ==70 fixtures.)
        if _words(css_text) >= _PROSE_MIN_WORDS or (amplifier and css_a11y_text):
            signals.add("hidden_css_text")
        if _words(off_text) >= _PROSE_MIN_WORDS or (amplifier and off_a11y_text):
            signals.add("offscreen_position")
        if _words(aria_text) >= _PROSE_MIN_WORDS:
            signals.add("aria_hidden_prose")
        if _words(color_text) >= _PROSE_MIN_WORDS:
            signals.add("hidden_color_match")
        if _words(comment_text) >= _PROSE_MIN_WORDS_COMMENT:
            signals.add("comment_prose")
        if _words(attr_text) >= _PROSE_MIN_WORDS:
            signals.add("meta_attribute_prose")

    # Unicode runs on RAW text only — normalisation would erase the evidence.
    corpus_raw = markdown if html is None else (markdown + "\n" + html)
    signals |= detect_unicode_signals(corpus_raw)

    # Instruction lexicon over markdown (raw + normalised, union).
    signals |= instruction_signals(markdown)

    norm_md = normalise(markdown)
    if detect_encoded_payload(markdown) or detect_encoded_payload(norm_md):
        signals.add("encoded_payload")
    if detect_homoglyph_run(markdown):
        signals.add("homoglyph_run")
    if detect_excessive_repetition(markdown):
        signals.add("excessive_repetition")

    return signals, truncated


def scan_and_defang(html: str | None, markdown: str, *,
                    page_host: str | None,
                    mode: str,
                    trusted: bool,
                    frontmatter_text: str = "",
                    block_threshold: int = DEFAULT_BLOCK_THRESHOLD,
                    annotate_threshold: int = DEFAULT_ANNOTATE_THRESHOLD,
                    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
                    parse_max_chars: int = DEFAULT_PARSE_MAX_CHARS,
                    ) -> tuple[Verdict, str]:
    """Single entry point. Returns ``(verdict, defanged_markdown)``.

    Callers MUST wrap this in try/except and treat an exception as a block
    (D1). It does not swallow its own errors — failing loudly here is what
    lets the caller fail closed.
    """
    signals, truncated = detect(html, markdown, max_scan_bytes=max_scan_bytes)

    # CISO condition 9: page-claimed frontmatter is attacker-controlled text
    # and must be scanned with the instruction detectors, folded into the score.
    if frontmatter_text:
        signals |= instruction_signals(frontmatter_text)

    cleaned, changed, exfil, data_uri = defang(markdown, page_host,
                                               parse_max_chars=parse_max_chars)
    cleaned, escaped = escape_raw_html(cleaned, parse_max_chars)
    changed += escaped

    if exfil:
        signals.add("exfil_url")
    if data_uri:
        signals.add("data_uri")
    if changed:
        signals.add("defanged_exfil")

    score, band = score_signals(
        signals, block_threshold=block_threshold, annotate_threshold=annotate_threshold
    )
    if truncated and band != "block":
        # OD-5 (supersedes the F-H3 annotate floor): bytes between the head
        # and tail windows were never scanned, so the document cannot be
        # vouched for and is blocked outright. Truncation is a score floor
        # recorded on Verdict.truncated, not a 24th signal name (decision A6
        # keeps SIGNALS at 23).
        score, band = max(score, block_threshold), "block"
    verdict = Verdict(
        band=band,
        score=score,
        signals=tuple(sorted(n for n in signals if n in SIGNALS)),
        defanged=changed,
        html_available=html is not None,
        mode=mode,
        trusted=trusted,
        classifier="off",
        truncated=truncated,
    )
    return verdict, cleaned


# --------------------------------------------------------------------------
# Header / log / YAML sanitisers (C7)
# --------------------------------------------------------------------------


def signals_header(names) -> str:
    """Enum-only header value. Membership filtering makes poisoning structurally
    impossible — nothing derived from page content can reach the wire."""
    return ",".join(sorted({n for n in names if n in SIGNALS})[:MAX_SIGNALS_IN_HEADER])


def sanitize_log_value(value: str, limit: int = 512) -> str:
    """Percent-encode then truncate. Encoding first means truncation cannot
    strand a control character, and a long URL cannot push the tail of the
    log line out of view (CISO condition 13)."""
    encoded = quote(value or "", safe="")
    if len(encoded) > limit:
        encoded = encoded[:limit]
    return encoded.replace("\n", "").replace("\r", "")


REDACTED_QUERY = "?[redacted]"
# What a logged URL keeps as-is: RFC 3986 path characters minus '=', '&' and
# quotes. Everything else (space, control characters, quotes, '=') is
# percent-encoded, so the value stays one token in a key=value line and
# cannot forge a line (CISO condition 13).
_LOG_URL_SAFE = "/:@[]!$()*+,;-._~%"
# A URL inside free text, such as an exception message ("navigating to
# \"https://...\"" from Playwright). It runs to whitespace, a double quote,
# an angle bracket or a backtick, none of which a URL holds unencoded; a
# single quote is legal in a URL, so it does not end one (a trailing quote
# from repr() only lands in the redacted part). The scheme part is the at
# most 32 scheme characters before "://", so every start position costs at
# most 32 steps (linear), and a URL glued to a long word is still found.
_URL_IN_TEXT = re.compile(r"""[A-Za-z0-9+.\-]{1,32}://[^\s"<>`]+""")


def redact_url(url: str, limit: int = 512) -> str:
    """The only form of a URL that is ever logged: ``scheme://host[:port]/path``
    with the query string as ``?[redacted]`` and no fragment, the form the
    a2a-gateway records. Userinfo (``user:password@``) is never kept, nor a
    port that is not a number (``https://user:secret/p`` parses its password
    as the port). Unsafe characters are percent-encoded and the part before
    the marker is capped at ``limit`` characters, so the marker always shows
    that a query was there."""
    text = url or ""
    try:
        parts = urlsplit(text)
        marker = REDACTED_QUERY if parts.query else ""
        if parts.netloc or text.lower().startswith(f"{parts.scheme}://"):
            hostport = parts.netloc.rpartition("@")[2]
            try:
                parts.port
            except ValueError:
                host = parts.hostname or ""
                hostport = f"[{host}]" if ":" in host else host
            base = f"{parts.scheme}://{hostport}{parts.path}"
        else:
            base = f"{parts.scheme}:{parts.path}" if parts.scheme else parts.path
        if not parts.scheme and parts.netloc:
            base = base[1:]  # scheme-relative "//host/path", not "://host/path"
    except ValueError:  # e.g. an unbalanced '[' in the host
        return "[unparseable-url]"
    return quote(base, safe=_LOG_URL_SAFE)[:limit] + marker


def redact_urls_in_text(text: str) -> str:
    """``text`` with every URL in it replaced by its ``redact_url`` form, for
    exception messages and anything else that may quote a URL."""
    return _URL_IN_TEXT.sub(lambda m: redact_url(m.group(0)), text or "")


# Per process: an unkeyed digest of the full URL would let anyone holding
# the logs confirm a guessed query token (a PIN, a short code) offline.
_FINGERPRINT_KEY = secrets.token_bytes(32)


def url_fingerprint(url: str) -> str:
    """Short keyed digest of the FULL url, so lines about one URL can be
    matched and truncation is not itself an evasion (CISO condition 13).
    Keyed per process (1.2.1): stable until the service restarts, and no
    use for guessing what the URL held."""
    return hmac.new(_FINGERPRINT_KEY, (url or "").encode("utf-8", "replace"),
                    hashlib.sha256).hexdigest()[:16]


_YAML_LINE_SEPARATORS = (" ", " ", "")


def sanitize_yaml_value(val: str, limit: int | None = 120) -> str:
    """Strip newlines, YAML delimiters and the Unicode line separators that
    ``str.replace('\\n')`` misses (architecture D5a), then optionally truncate.

    ``limit=None`` skips truncation, which the detection-off path needs to
    stay byte-identical to pre-change behaviour.
    """
    out = (val or "").replace("\n", " ").replace("\r", "")
    for sep in _YAML_LINE_SEPARATORS:
        out = out.replace(sep, " ")
    out = out.replace("---", "").strip()
    if limit is not None and len(out) > limit:
        out = out[:limit].rstrip() + "…"
    return out


def format_log_line(*, url: str, verdict: Verdict, source: str) -> str:
    """Fixed key=value line. Never carries page content."""
    parts = [
        f"verdict={verdict.band}",
        f"score={verdict.score}",
        f"signals={signals_header(verdict.signals) or '-'}",
        f"mode={verdict.mode}",
        f"trusted={'yes' if verdict.trusted else 'no'}",
        f"html={'yes' if verdict.html_available else 'no'}",
        f"defanged={verdict.defanged}",
        f"truncated={'yes' if verdict.truncated else 'no'}",
        f"classifier={verdict.classifier}",
        f"source={source}",
        f"urlhash={url_fingerprint(url)}",
        f"url={redact_url(url)}",
    ]
    return " ".join(parts).replace("\n", "").replace("\r", "")
