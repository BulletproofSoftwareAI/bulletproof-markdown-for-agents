"""Golden master — INJECTION_DETECTION=off must reproduce pre-change output.

The baseline in tests/golden/baseline.json was captured by running
tools/capture_golden.py against a git worktree of the pre-change revision (an
earlier internal revision, not in this repository), the commit before
any of this work landed — a recording of what the code ACTUALLY did, not a
transcription of what the author believed it did. It is no longer a pure
recording of that revision: it carries documented deltas. The round-3 YAML
frontmatter quoting (G-B1) is in the baseline file itself;
the CISO condition 9 415 body and the B-11 origin_404 status change are
declared below as explicit exceptions, so any NEW deviation still fails.

Replay runs in a subprocess so the module reloads and os.environ mutation
cannot leak into the rest of the suite.
"""

import base64
import json
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
BASELINE = json.loads((REPO / "tests" / "golden" / "baseline.json").read_text())

# Deviations that are deliberate security fixes, not regressions. Each one is
# a CISO condition; asserting them explicitly means a NEW deviation still
# fails the test rather than being lost in a blanket exclusion.
INTENTIONAL_DEVIATIONS = {
    "unsupported_content_type": (
        "CISO condition 9: the 415 body echoed the origin's Content-Type "
        "verbatim. Verified live that an agent chat bridge consumes response bodies "
        "directly, so an attacker-chosen Content-Type was a real injection "
        "channel. The body is now a static string. The fixture type moved "
        "from application/pdf to image/png because application/pdf became a "
        "supported document type (markitdown spec REQ-MID-020); this entry "
        "was re-recorded from the pre-change revision, every other entry is unchanged."
    ),
}

# Deviations that change the STATUS as well as the body. Kept out of
# INTENTIONAL_DEVIATIONS so the status-preserving rule still holds there.
STATUS_CHANGING_DEVIATIONS = {
    "origin_404": (
        "B-11 (consensus finding, adversarial review 2026-10-02): a non-200 "
        "origin status was passed through with a text body (a 204/304 with a "
        "body violates HTTP). Every non-200 origin status is now a 502 with "
        "X-Origin-Status: <code> and a constant body."
    ),
}


def _replay(*env: str) -> dict:
    out = REPO / "tests" / "golden" / ".replay.json"
    cmd = [
        sys.executable, str(REPO / "tools" / "capture_golden.py"),
        "--app-dir", str(REPO / "app"), "--out", str(out),
    ]
    for pair in env:
        cmd += ["--env", pair]
    subprocess.run(cmd, check=True, cwd=REPO, capture_output=True)
    data = json.loads(out.read_text())
    out.unlink(missing_ok=True)
    return data


@pytest.fixture(scope="module")
def replay_off():
    return _replay("INJECTION_DETECTION=off", "INJECTION_ENVELOPE=off")


@pytest.fixture(scope="module")
def replay_on():
    return _replay("INJECTION_DETECTION=on", "INJECTION_ENVELOPE=on")


def test_baseline_covers_the_required_fixture_shapes():
    """D3 named two fixtures without which the regression is invisible."""
    assert "native_markdown" in BASELINE
    assert "cache_hit_replay" in BASELINE
    assert len(BASELINE) >= 6


@pytest.mark.parametrize("name", sorted(BASELINE))
def test_detection_off_is_byte_identical(name, replay_off):
    expected, actual = BASELINE[name], replay_off[name]
    if name in INTENTIONAL_DEVIATIONS:
        pytest.skip(INTENTIONAL_DEVIATIONS[name])
    if name in STATUS_CHANGING_DEVIATIONS:
        pytest.skip(STATUS_CHANGING_DEVIATIONS[name])
    assert actual["status"] == expected["status"], name
    # Header SET equality catches an accidentally-always-emitted
    # X-Injection-Detection (architecture §8).
    assert actual["headers"] == expected["headers"], name
    assert actual["body_b64"] == expected["body_b64"], name


@pytest.mark.parametrize("name", sorted(INTENTIONAL_DEVIATIONS))
def test_intentional_deviations_are_status_preserving(name, replay_off):
    """A deliberate body change must not also silently change the status."""
    assert replay_off[name]["status"] == BASELINE[name]["status"]


def test_origin_404_is_now_502_with_origin_status(replay_off):
    """B-11: the one documented status-changing deviation, asserted exactly."""
    old, new = BASELINE["origin_404"], replay_off["origin_404"]
    assert old["status"] == 404, "baseline should show the old pass-through"
    assert new["status"] == 502
    assert new["headers"]["x-origin-status"] == "404"
    assert set(new["headers"]) == set(old["headers"]) | {"x-origin-status"}
    assert base64.b64decode(new["body_b64"]) == b"Origin returned an error"


def test_415_body_no_longer_echoes_the_content_type(replay_off):
    old = base64.b64decode(BASELINE["unsupported_content_type"]["body_b64"])
    new = base64.b64decode(replay_off["unsupported_content_type"]["body_b64"])
    assert b"image/png" in old, "baseline should show the old echo"
    assert b"image/png" not in new
    assert new == b"Unsupported content type"


def test_no_injection_headers_leak_when_disabled(replay_off):
    for name, case in replay_off.items():
        for header in case["headers"]:
            assert not header.startswith("x-injection"), f"{name}: {header}"


def test_native_path_gains_no_frontmatter_or_cache_header(replay_off):
    """D3: a single unified _finalise would have added frontmatter, a cache
    write and X-Cache to the native branch — an output change with detection
    off, and invisible without this fixture."""
    case = replay_off["native_markdown"]
    assert "x-cache" not in case["headers"]
    body = base64.b64decode(case["body_b64"]).decode()
    assert not body.startswith("---")
    assert body == base64.b64decode(BASELINE["native_markdown"]["body_b64"]).decode()


def test_cache_hit_replay_is_unchanged(replay_off):
    assert replay_off["cache_hit_replay"] == BASELINE["cache_hit_replay"]
    assert replay_off["cache_hit_replay"]["headers"]["x-cache"] == "HIT"


# --------------------------------------------------------------------------
# Trusted-host identity WITH the feature fully enabled (operator ruling).
# --------------------------------------------------------------------------

TRUSTED_CASES = ["header_mode_trusted_host", "header_mode_trusted_exfil_verbatim"]


@pytest.mark.parametrize("name", TRUSTED_CASES)
def test_trusted_host_body_is_byte_identical_with_feature_enabled(name, replay_on):
    """trusted.io must see no change at all, even with detection AND the
    envelope switched on. Body bytes are the contract; the response gains
    X-Injection-Detection: bypassed, which is additive and is what makes the
    trust decision externally assertable (architecture §4)."""
    assert replay_on[name]["body_b64"] == BASELINE[name]["body_b64"], name
    assert replay_on[name]["status"] == BASELINE[name]["status"]


@pytest.mark.parametrize("name", TRUSTED_CASES)
def test_trusted_host_gains_only_the_bypass_header(name, replay_on):
    new_headers = set(replay_on[name]["headers"]) - set(BASELINE[name]["headers"])
    assert new_headers == {"x-injection-detection"}, new_headers
    assert replay_on[name]["headers"]["x-injection-detection"] == "bypassed"


def test_trusted_exfil_url_survives_verbatim(replay_on):
    """Trusted content is not defanged — that is the whole point of the
    allowlist, and it is why the allowlist must stay small."""
    body = base64.b64decode(replay_on["header_mode_trusted_exfil_verbatim"]["body_b64"])
    assert b"tracker.evil.tld" in body


def test_sidecar_body_identical_with_feature_enabled(replay_on):
    """Spec §4: must not break mode 3."""
    assert replay_on["sidecar_mode"]["body_b64"] == BASELINE["sidecar_mode"]["body_b64"]


def test_untrusted_content_does_change_when_enabled(replay_on):
    """Control for the tests above: if nothing changed anywhere, they would
    all pass vacuously."""
    assert replay_on["exfil_page"]["body_b64"] != BASELINE["exfil_page"]["body_b64"]
    assert replay_on["hidden_text_injection"]["status"] == 403
