"""Raw-HTML neutralisation must fail closed.

Adversarial review 2026-10-01 (batch A, verified end to end through
scan_and_defang): the old ``<[^<>]{0,4000}>`` tag matcher never matched a tag
whose quoted attribute contained ``<`` or that ran past 4000 characters, so
those ``<img>`` tags survived unescaped and a CommonMark renderer loaded the
remote URL with no click (zero-click exfiltration).
"""

from html.parser import HTMLParser

import pytest
from markdown_it import MarkdownIt

from app.injection import escape_raw_html, scan_and_defang

_MD = MarkdownIt("commonmark")

BYPASSES = {
    "quoted_lt_in_alt": "Hello\n\n<img src=https://evil.tld/a.png alt='<'>\n",
    "over_4000_chars": 'Hi <img src="https://evil.tld/a.png" alt="' + "A" * 4100 + '">',
    "html_block_title_lt": '<div>\n<img src="https://evil.tld/a.png" title="a<b">\n</div>\n',
    "uppercase_padded": '<IMG\n  alt="x>y" SRC="https://evil.tld/a.png">',
    "benign_tag_style_after_padding": (
        '<div title="' + "A" * 4100 + '" style="background:url(https://evil.tld/a.png)">x</div>'
    ),
    "benign_tag_quoted_gt_then_src": "<video poster='a>b' src=https://evil.tld/v.mp4>",
    "inner_tag_in_quoted_attr": '<span title="<img src=https://evil.tld/a.png>">t</span>',
}


class _LiveAttrFinder(HTMLParser):
    """Collects real rendered elements whose attributes reference evil.tld."""

    def __init__(self):
        super().__init__()
        self.hits = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if value and "evil.tld" in value and name in ("src", "poster", "style", "href", "srcset"):
                self.hits.append((tag, name))


def _live_remote_fetch(markdown: str) -> bool:
    finder = _LiveAttrFinder()
    finder.feed(_MD.render(markdown))
    return bool(finder.hits)


@pytest.mark.parametrize("name", sorted(BYPASSES))
def test_escape_raw_html_neutralises_bypass(name):
    out, count = escape_raw_html(BYPASSES[name])
    assert count >= 1
    assert not _live_remote_fetch(out), _MD.render(out)


@pytest.mark.parametrize("name", sorted(BYPASSES))
def test_full_pipeline_serves_no_live_remote_tag(name):
    text = "Some ordinary article text about gardening.\n\n" + BYPASSES[name]
    _verdict, out = scan_and_defang(None, text, page_host="example.com",
                                    mode="explicit", trusted=False)
    assert not _live_remote_fetch(out), _MD.render(out)


@pytest.mark.parametrize("text", [
    "See <https://example.com/docs> for details.",
    "Mail <someone@example.com> today.",
    "If a < b and c > d then swap.",
    "Use <kbd>Ctrl</kbd> and <em>emphasis</em> freely.",
    "Plain prose with no markup at all.",
])
def test_benign_constructs_left_alone(text):
    out, count = escape_raw_html(text)
    assert (out, count) == (text, 0)


def test_unterminated_benign_opener_fails_closed():
    """An opener with no closing '>' inside the window is escaped, not trusted."""
    text = "<div " + "a" * 5000 + " src=https://evil.tld/a.png>"
    out, count = escape_raw_html(text)
    assert count == 1
    assert out.startswith("&lt;div ")


def test_linear_on_many_openers():
    """Adversarial input: many openers without '>' must not go quadratic."""
    import time
    text = "<a " * 60_000
    start = time.monotonic()
    escape_raw_html(text)
    assert time.monotonic() - start < 2.0


# Pre-release review 2026-10-04 (B1): with a '>' inside every window the old
# per-opener body regex re-scanned the shared body for each opener, so 180 KB
# took 12 s and a 5 MB native-markdown page pinned a scan worker for minutes.

import random
import re
import time

_REF_BODY_RE = re.compile(r"""(?:[^"'>]++|"[^"]*+"|'[^']*+')*+>""")


def _reference_escape(text):
    """The earlier per-opener algorithm (an internal revision), kept as the behavioural oracle."""
    from app import injection as inj
    out, prev, count = [], 0, 0
    for m in inj._TAG_OPEN_RE.finditer(text):
        body = _REF_BODY_RE.match(text, m.end(),
                                  min(len(text), m.end() + inj._TAG_SCAN_WINDOW))
        if (m.group(1).lower() in inj._DANGEROUS_TAGS or body is None
                or inj._DANGEROUS_ATTR_RE.search(text, m.end(), body.end())):
            out.append(text[prev:m.start()] + "&lt;")
            prev = m.start() + 1
            count += 1
    out.append(text[prev:])
    return "".join(out), count


_TOKS = ["<a", "<b", "<img", "</p", "<div", " ", "x", '"', "'", ">", "=",
         " src=", " href=", " title=", " data-x=", " onclick=", "<", "\n",
         "<https://x.y>", "/", "<data-x ="]


def test_matches_reference_on_random_markup():
    rng = random.Random(20261004)
    for _ in range(5000):
        text = "".join(rng.choice(_TOKS) for _ in range(rng.randint(1, 60)))
        assert escape_raw_html(text) == _reference_escape(text), repr(text)


@pytest.mark.parametrize("k", [3998, 3999, 4000, 4001])
def test_matches_reference_at_window_edge(k):
    for text in ("<a " + "x" * k + ">", '<a title="' + "x" * k + '">',
                 "<a " + "x" * k + " src=1>"):
        assert escape_raw_html(text) == _reference_escape(text)


@pytest.mark.parametrize("text", [
    ("<a " * 1333 + ">") * 45,          # the review's 12 s shape, 180 KB
    ("<a title=" * 444 + ">") * 45,
    '<a "x" ' * 30_000,
])
def test_linear_when_a_gt_falls_inside_every_window(text):
    start = time.monotonic()
    escape_raw_html(text, parse_max_chars=10**9)  # cap off: algorithm alone
    assert time.monotonic() - start < 1.0


def test_five_megabyte_page_is_bounded():
    text = ("<a " * 1333 + ">") * 1250  # MAX_HTML_BYTES-sized native markdown
    start = time.monotonic()
    escape_raw_html(text)
    assert time.monotonic() - start < 2.0


def test_openers_past_parse_cap_escaped_unjudged():
    head = "x" * 100
    text = head + "<em>ok</em>"
    assert escape_raw_html(text, parse_max_chars=50) == (head + "&lt;em>ok&lt;/em>", 2)
    assert escape_raw_html(text, parse_max_chars=1000) == (text, 0)


def test_scan_and_defang_bounded_on_hostile_native_markdown():
    text = ("<a " * 1333 + ">") * 225  # 900 KB
    start = time.monotonic()
    scan_and_defang(None, text, page_host="example.com",
                    mode="explicit", trusted=False)
    assert time.monotonic() - start < 5.0


def test_window_intact_for_opener_just_below_parse_cap():
    """Independent review: a judged opener near the cap keeps its full window."""
    text = "x" * 999 + "<a " + "y" * 3998 + ">"
    assert escape_raw_html(text, parse_max_chars=1000) == _reference_escape(text)
    name = "q" * 64
    text = "x" * 999 + "</" + name + " " + "y" * 3990 + ">"
    assert escape_raw_html(text, parse_max_chars=1000) == _reference_escape(text)
