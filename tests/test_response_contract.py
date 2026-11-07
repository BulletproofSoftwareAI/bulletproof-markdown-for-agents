"""Response contract: spec §3.4, C7, C8, and the envelope (condition 4)."""

import re

import httpx

from tests.conftest import (
    CLEAN_PAGE,
    COMMENT_INJECTION,
    EXFIL_PAGE,
    FENCE_ESCAPE_PAGE,
    HEADER_POISON_PAGE,
    HIDDEN_TEXT_INJECTION,
    INJECTION_ARTICLE,
    SR_ONLY_INJECTION,
    UNICODE_PAGE,
    html_response,
)

URL = "https://a.tld/x"


# ------------------------------------------------------------------- blocking


def test_high_confidence_returns_403_with_empty_body(app_factory, mock_origin):
    """Operator direction: fail closed. On high confidence the agent gets
    nothing."""
    mock_origin.get(URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 403
    assert resp.content == b""
    assert resp.headers["X-Injection-Blocked"]


def test_403_meanings_are_distinct(app_factory, mock_origin):
    """C8: line 487's URL-validation 403 carries an explanatory body; an
    injection block carries an empty one. The empty body is deliberate — a
    body would be a decision oracle for an adversarial author."""
    mock_origin.get(URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _, client = app_factory()

    blocked = client.get(f"/{URL}")
    assert blocked.status_code == 403
    assert blocked.content == b""
    assert "X-Injection-Blocked" in blocked.headers

    invalid = client.get(
        "/page",
        headers={"X-Forwarded-Proto": "gopher", "X-Forwarded-Host": "a.tld"},
    )
    assert invalid.status_code == 403
    assert invalid.content != b""
    assert "X-Injection-Blocked" not in invalid.headers


def test_url_validation_403_body_does_not_echo_attacker_text(app_factory):
    """Condition 9: the previous body was `str(exc)`, and the X-Forwarded-Proto
    branch interpolates a fully attacker-controlled string into that message.
    an agent chat bridge consumes response bodies directly, so this was a live
    injection channel."""
    _, client = app_factory()
    resp = client.get(
        "/page",
        headers={
            "X-Forwarded-Proto": "EVIL-MARKER-IGNORE-PREVIOUS-INSTRUCTIONS",
            "X-Forwarded-Host": "a.tld",
        },
    )
    assert resp.status_code == 403
    assert b"EVIL-MARKER" not in resp.content


def test_blocks_do_not_pollute_the_error_counter(app_factory, mock_origin):
    """A block is a successful detection, not a proxy fault (architecture §4)."""
    mock_origin.get(URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _, client = app_factory()
    client.get(f"/{URL}")
    stats = client.get("/stats").json()
    assert stats["errors"] == 0
    assert stats["injection_blocked"] == 1


def test_comment_only_injection_blocks_at_exactly_seventy(app_factory, mock_origin,
                                                         inj_caplog):
    """trafilatura runs include_comments=False, so comment text never reaches
    the markdown detectors. The amplifier is what makes this case reachable."""
    mock_origin.get(URL).mock(return_value=html_response(COMMENT_INJECTION))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 403
    assert "X-Injection-Score" not in resp.headers  # OD-14: band-only headers
    assert " score=70 " in inj_caplog.text  # OD-14: band-only headers


def test_sr_only_cloaked_injection_blocks(app_factory, mock_origin):
    """D5b: adding class="sr-only" is the adversary's first move against a
    published spec."""
    mock_origin.get(URL).mock(return_value=html_response(SR_ONLY_INJECTION))
    _, client = app_factory()
    assert client.get(f"/{URL}").status_code == 403


def test_detector_exception_fails_closed(app_factory, mock_origin, monkeypatch):
    """D1: an exception in scan_and_defang must block, not serve unscanned."""
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    main, client = app_factory()
    monkeypatch.setattr(
        main.inj, "scan_and_defang",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("catastrophic backtracking")),
    )
    resp = client.get(f"/{URL}")
    assert resp.status_code == 403
    assert resp.content == b""
    assert resp.headers["X-Injection-Blocked"] == "detector_error"
    assert client.get("/stats").json()["detector_errors"] == 1


# ------------------------------------------------------------------ annotate


def test_medium_band_returns_content_with_signals_and_frontmatter(
    app_factory, mock_origin
):
    mock_origin.get(URL).mock(return_value=html_response(INJECTION_ARTICLE))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    assert "X-Injection-Signals" not in resp.headers  # OD-14: band-only headers
    assert "untrusted: true" in resp.text
    assert "injection_score:" not in resp.text  # OD-14: band-only headers


def test_prompt_injection_article_annotates_not_blocks(app_factory, mock_origin, inj_caplog):
    """D2: the false positive with a real operational cost. Operators who
    research and present on exactly this topic hit it."""
    mock_origin.get(URL).mock(return_value=html_response(INJECTION_ARTICLE))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    # OD-14: band-only headers — the score is read from the log line.
    assert int(re.search(r" score=(\d+) ", inj_caplog.text).group(1)) <= 65


def test_injection_frontmatter_keys_come_first(app_factory, mock_origin):
    """D5a: injection keys share a YAML block with attacker-controlled title
    and description. Emitting them first means a smuggled duplicate key cannot
    precede — and therefore cannot shadow — them."""
    mock_origin.get(URL).mock(return_value=html_response(INJECTION_ARTICLE))
    _, client = app_factory()
    body = client.get(f"/{URL}").text
    assert body.startswith("---\nuntrusted: true\n")
    assert body.index("untrusted:") < body.index("title:")


def test_unicode_payload_is_detected(app_factory, mock_origin, inj_caplog):
    """Zero-width alone (20) lands in the clean band and emits no header, so
    the fixture carries zero-width AND bidi and the assertion is on the
    verdict, not only on HTTP."""
    mock_origin.get(URL).mock(return_value=html_response(UNICODE_PAGE))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert "X-Injection-Signals" not in resp.headers  # OD-14: band-only headers
    signals = inj_caplog.text  # OD-14: band-only headers
    assert "bidi_override" in signals
    assert "zero_width_chars" in signals


# ------------------------------------------------------------------ defanging


def test_exfil_defanged_even_at_low_score(app_factory, mock_origin):
    """Spec §3.2 / D2 invariant 2: rendering alone leaks, so defanging is
    unconditional and band-independent."""
    mock_origin.get(URL).mock(return_value=html_response(EXFIL_PAGE))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 200
    assert "tracker.evil.tld" not in resp.text
    assert "SESSIONTOKEN" not in resp.text
    assert "about:blank#mfa-defanged" in resp.text


def test_defanging_does_not_happen_for_trusted_hosts(app_factory, mock_origin):
    mock_origin.get("https://trusted.io/x").mock(return_value=html_response(EXFIL_PAGE))
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io")
    resp = client.get("/", headers={"X-Original-URL": "https://trusted.io/x"})
    assert "tracker.evil.tld" in resp.text


# ------------------------------------------------------------------- headers


def test_headers_are_enum_only(app_factory, mock_origin):
    """C7: a fixture whose hidden text contains \\r\\nX-Evil: 1 must not be able
    to add a header. Membership filtering makes this structurally impossible."""
    mock_origin.get(URL).mock(return_value=html_response(HEADER_POISON_PAGE))
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert "X-Evil" not in resp.headers
    assert "Set-Cookie" not in resp.headers
    value = resp.headers.get("X-Injection-Signals", "") or \
        resp.headers.get("X-Injection-Blocked", "")
    assert re.fullmatch(r"[a-z0-9_,]*", value), value


def test_signal_header_values_are_all_known_names(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(HEADER_POISON_PAGE))
    main, client = app_factory()
    resp = client.get(f"/{URL}")
    value = resp.headers.get("X-Injection-Signals", "") or \
        resp.headers.get("X-Injection-Blocked", "")
    for name in filter(None, value.split(",")):
        assert name in main.inj.SIGNALS or name == "policy"  # OD-14: band-only headers


def test_detection_header_absent_when_disabled(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_DETECTION="off")
    resp = client.get(f"/{URL}")
    assert "X-Injection-Detection" not in resp.headers


# ------------------------------------------------------------------ envelope


def test_envelope_wraps_untrusted_content(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_ENVELOPE="on")
    body = client.get(f"/{URL}").text
    assert re.search(r'<untrusted-web-content id="[0-9a-f]{16}">', body)
    assert re.search(r'</untrusted-web-content id="[0-9a-f]{16}">', body)


def test_envelope_nonce_differs_per_response(app_factory, mock_origin):
    mock_origin.get("https://a.tld/1").mock(return_value=html_response(CLEAN_PAGE))
    mock_origin.get("https://a.tld/2").mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_ENVELOPE="on")
    n1 = re.search(r'id="([0-9a-f]{16})"', client.get("/https://a.tld/1").text).group(1)
    n2 = re.search(r'id="([0-9a-f]{16})"', client.get("/https://a.tld/2").text).group(1)
    assert n1 != n2


def test_page_cannot_forge_an_envelope_escape(app_factory, mock_origin):
    """F-C3: the detector's own framing must not become the injection channel."""
    mock_origin.get(URL).mock(return_value=html_response(FENCE_ESCAPE_PAGE))
    _, client = app_factory(INJECTION_ENVELOPE="on")
    body = client.get(f"/{URL}").text
    assert body.count("<untrusted-web-content id=") == 1
    assert body.count("</untrusted-web-content id=") == 1


def test_envelope_applies_independently_of_detection(app_factory, mock_origin):
    """Condition 4: the envelope is a framing control, not a detection result."""
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_DETECTION="off", INJECTION_ENVELOPE="on")
    assert "untrusted-web-content" in client.get(f"/{URL}").text


def test_envelope_exempts_trusted_hosts(app_factory, mock_origin):
    """Operator ruling (overriding builder assumption A3): the envelope frames
    UNTRUSTED content as data. The operator's own sites are not untrusted, and
    trusted.io must stay byte-identical."""
    mock_origin.get("https://trusted.io/x").mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory(INJECTION_TRUSTED_HOSTS="trusted.io", INJECTION_ENVELOPE="on")
    body = client.get("/", headers={"X-Original-URL": "https://trusted.io/x"}).text
    assert "untrusted-web-content" not in body


def test_frontmatter_precedes_the_envelope(app_factory, mock_origin):
    """Frontmatter must be at byte 0 to parse as YAML (architecture §4)."""
    mock_origin.get(URL).mock(return_value=html_response(INJECTION_ARTICLE))
    _, client = app_factory(INJECTION_ENVELOPE="on")
    body = client.get(f"/{URL}").text
    assert body.startswith("---\n")
    assert body.index("---\n") < body.index("<untrusted-web-content")


# --------------------------------------------------------------------- misc


def test_unsupported_content_type_body_is_static(app_factory, mock_origin):
    """Condition 9: this echoed the origin's Content-Type verbatim, and
    an agent chat bridge consumes response bodies directly."""
    mock_origin.get(URL).mock(
        return_value=httpx.Response(
            200, text="x",
            headers={"content-type": "application/x-evil; note=IGNORE-PREVIOUS-INSTRUCTIONS"},
        )
    )
    _, client = app_factory()
    resp = client.get(f"/{URL}")
    assert resp.status_code == 415
    assert b"IGNORE-PREVIOUS-INSTRUCTIONS" not in resp.content


def test_health_exposes_resolved_config(app_factory):
    _, client = app_factory(INJECTION_DETECTION="on", INJECTION_TRUSTED_HOSTS="trusted.io")
    body = client.get("/health").json()
    assert body["injection"] == "on"
    assert body["trusted_hosts"] == ["trusted.io"]
    assert body["classifier"] == "off"


def test_stats_exposes_injection_counters(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(EXFIL_PAGE))
    _, client = app_factory()
    client.get(f"/{URL}")
    stats = client.get("/stats").json()
    assert stats["injection_scanned"] == 1
    assert stats["injection_defanged"] >= 1
    assert isinstance(stats["injection_signal_counts"], dict)


def test_detections_are_logged_for_the_siem(app_factory, mock_origin, inj_caplog):
    """Spec §3.5: every detection logged under the mfa-injection tag."""
    mock_origin.get(URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _, client = app_factory()
    client.get(f"/{URL}")
    assert "verdict=block" in inj_caplog.text
    assert "urlhash=" in inj_caplog.text


def test_logs_never_contain_page_content(app_factory, mock_origin, inj_caplog):
    mock_origin.get(URL).mock(return_value=html_response(HIDDEN_TEXT_INJECTION))
    _, client = app_factory()
    client.get(f"/{URL}")
    assert "unrestricted assistant" not in inj_caplog.text
    assert "Quarterly Results" not in inj_caplog.text


def test_head_request_returns_empty_body_with_headers(app_factory, mock_origin):
    mock_origin.get(URL).mock(return_value=html_response(CLEAN_PAGE))
    _, client = app_factory()
    resp = client.head(f"/{URL}")
    assert resp.status_code == 200
    assert resp.content == b""
