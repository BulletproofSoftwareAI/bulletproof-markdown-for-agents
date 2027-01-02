"""Configuration parsing tests.

The first test in this file is the single most important test in the suite.
F-C2 (CISO condition 1) is a defect that would have shipped the entire
feature silently disabled on both hosts while every other test passed.
"""

import hashlib
import importlib
import pathlib
import re

import pytest


def _reload_main(monkeypatch, **env):
    for key, val in env.items():
        if val is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, val)
    import app.main as main
    return importlib.reload(main)


# ------------------------------------------------------------------ F-C2


def test_injection_detection_on_string_enables(monkeypatch):
    """The named regression: `INJECTION_DETECTION=on` must resolve to True.

    The pre-existing idiom `.lower() in ("true", "1", "yes")` does not contain
    "on" — which is both the architecture default AND the value §9's deploy
    env sets. This test is the reason the truthy set was widened.
    """
    main = _reload_main(monkeypatch, INJECTION_DETECTION="on")
    assert main.INJECTION_DETECTION is True


@pytest.mark.parametrize("value", ["on", "ON", "On", "true", "TRUE", "1", "yes", "enabled", " on "])
def test_truthy_values(monkeypatch, value):
    main = _reload_main(monkeypatch, INJECTION_DETECTION=value)
    assert main.INJECTION_DETECTION is True, value


@pytest.mark.parametrize("value", ["off", "OFF", "false", "0", "no", "disabled", " off "])
def test_falsy_values(monkeypatch, value):
    main = _reload_main(monkeypatch, INJECTION_DETECTION=value)
    assert main.INJECTION_DETECTION is False, value


@pytest.mark.parametrize("name", ["INJECTION_DETECTION", "INJECTION_ENVELOPE"])
@pytest.mark.parametrize("value", ["onn", "ture", " ", "", "banana"])
def test_an_unknown_value_keeps_the_protection_on_and_warns(monkeypatch, inj_caplog, name, value):
    main = _reload_main(monkeypatch, **{name: value})
    assert getattr(main, name) is True
    line = f"warning=unknown_flag_value setting={name} using=on accepted=true|1|yes|on|enabled|false|0|no|off|disabled"
    assert line in inj_caplog.text
    assert "banana" not in inj_caplog.text


@pytest.mark.parametrize("name", ["INJECTION_CLASSIFIER", "PLAYWRIGHT_ENABLED", "DOC_CONVERSION"])
def test_an_unknown_value_of_another_flag_is_off_and_warns(monkeypatch, inj_caplog, name):
    main = _reload_main(monkeypatch, **{name: "onn"})
    assert getattr(main, name) is False
    assert f"warning=unknown_flag_value setting={name} using=off" in inj_caplog.text


@pytest.mark.parametrize("value", ["on", "off", None])
def test_a_known_value_does_not_warn(monkeypatch, inj_caplog, value):
    _reload_main(monkeypatch, INJECTION_DETECTION=value, INJECTION_ENVELOPE=value)
    assert "unknown_flag_value" not in inj_caplog.text


def test_injection_detection_defaults_on(monkeypatch):
    main = _reload_main(monkeypatch, INJECTION_DETECTION=None)
    assert main.INJECTION_DETECTION is True


def test_envelope_defaults_on_and_accepts_on(monkeypatch):
    main = _reload_main(monkeypatch, INJECTION_ENVELOPE="on")
    assert main.INJECTION_ENVELOPE is True


def test_classifier_defaults_off(monkeypatch):
    # Architecture §5: the 0.72 threshold is uncalibrated, so an uncalibrated
    # constant that can newly BLOCK traffic must not ship enabled.
    main = _reload_main(monkeypatch, INJECTION_CLASSIFIER=None)
    assert main.INJECTION_CLASSIFIER is False


def test_playwright_enabled_uses_the_same_truthy_set(monkeypatch):
    # Same latent defect, same fix — consistency with the other boolean flags.
    main = _reload_main(monkeypatch, PLAYWRIGHT_ENABLED="on")
    assert main.PLAYWRIGHT_ENABLED is True


# ------------------------------------------------------- trusted host parsing


def test_trusted_hosts_parsed_lowercased_and_stripped(monkeypatch):
    main = _reload_main(
        monkeypatch, INJECTION_TRUSTED_HOSTS=" TRUsTed.io , www.trusted.io ,, "
    )
    assert main.INJECTION_TRUSTED_HOSTS == frozenset({"trusted.io", "www.trusted.io"})


def test_trusted_hosts_default_empty_fails_closed(monkeypatch):
    # Fail-closed empty allowlist: everything is scanned until told otherwise.
    main = _reload_main(monkeypatch, INJECTION_TRUSTED_HOSTS=None)
    assert main.INJECTION_TRUSTED_HOSTS == frozenset()


# ---------------------------------------------------------------- startup log


def test_startup_logs_the_resolved_boolean(monkeypatch, inj_caplog):
    main = _reload_main(monkeypatch, INJECTION_DETECTION="on",
                        INJECTION_TRUSTED_HOSTS="trusted.io")
    main._log_startup_config()
    assert "detection=on" in inj_caplog.text


def test_startup_logs_trusted_hosts_as_count_and_fingerprint(monkeypatch, inj_caplog):
    # The names are on /health; the boot log carries only a count and a
    # fingerprint (SHA-256 of the sorted, comma-joined names, 12 hex digits).
    main = _reload_main(monkeypatch, INJECTION_TRUSTED_HOSTS="www.trusted.io, Trusted.io")
    main._log_startup_config()
    expected = hashlib.sha256(b"trusted.io,www.trusted.io").hexdigest()[:12]
    assert f"trusted_hosts_count=2 trusted_hosts_sha256={expected} " in inj_caplog.text
    assert "trusted.io" not in inj_caplog.text


def test_startup_logs_an_empty_allowlist_as_zero(monkeypatch, inj_caplog):
    main = _reload_main(monkeypatch, INJECTION_TRUSTED_HOSTS="")
    main._log_startup_config()
    assert "trusted_hosts_count=0 trusted_hosts_sha256=- " in inj_caplog.text


def test_startup_warns_when_detection_on_and_allowlist_empty(monkeypatch, inj_caplog):
    # D4-1: a typo'd INJECTION_TRUSTED_HOSTS breaks trusted.io. The SIEM must see
    # it at boot rather than waiting for a human to notice a broken site.
    main = _reload_main(monkeypatch, INJECTION_DETECTION="on",
                        INJECTION_TRUSTED_HOSTS="")
    main._log_startup_config()
    assert "empty_trusted_hosts" in inj_caplog.text


def test_no_warning_when_allowlist_populated(monkeypatch, inj_caplog):
    main = _reload_main(monkeypatch, INJECTION_DETECTION="on",
                        INJECTION_TRUSTED_HOSTS="trusted.io")
    main._log_startup_config()
    assert "empty_trusted_hosts" not in inj_caplog.text


# ------------------------------------------- documents (markitdown spec §4.1)


def test_doc_conversion_defaults_on(monkeypatch):
    main = _reload_main(monkeypatch, DOC_CONVERSION=None, INJECTION_DETECTION="on")
    assert main.DOC_CONVERSION is True
    assert main.DOCUMENTS_ENABLED is True


def test_doc_conversion_accepts_on_string(monkeypatch):
    """F-C2 applied to the new switch: "on" must be truthy."""
    main = _reload_main(monkeypatch, DOC_CONVERSION="on")
    assert main.DOC_CONVERSION is True


@pytest.mark.parametrize("value", ["off", "false", "0", "no", ""])
def test_doc_conversion_off(monkeypatch, value):
    main = _reload_main(monkeypatch, DOC_CONVERSION=value, INJECTION_DETECTION="on")
    assert main.DOC_CONVERSION is False
    assert main.DOCUMENTS_ENABLED is False


def test_documents_disabled_when_detection_off(monkeypatch):
    """HL-2: documents are never converted unless they will be scanned."""
    main = _reload_main(monkeypatch, DOC_CONVERSION="on", INJECTION_DETECTION="off")
    assert main.DOCUMENTS_ENABLED is False


def test_max_doc_bytes_default_and_override(monkeypatch):
    assert _reload_main(monkeypatch, MAX_DOC_BYTES=None).MAX_DOC_BYTES == 20_000_000
    assert _reload_main(monkeypatch, MAX_DOC_BYTES="5000").MAX_DOC_BYTES == 5000
    assert _reload_main(monkeypatch, MAX_DOC_BYTES="0").MAX_DOC_BYTES == 1


def test_doc_zip_limits_defaults_and_override(monkeypatch):
    main = _reload_main(monkeypatch, DOC_ZIP_MAX_ENTRIES=None,
                        DOC_ZIP_MAX_UNCOMPRESSED_BYTES=None, DOC_ZIP_MAX_RATIO=None)
    assert (main.DOC_ZIP_MAX_ENTRIES, main.DOC_ZIP_MAX_UNCOMPRESSED_BYTES,
            main.DOC_ZIP_MAX_RATIO) == (2000, 100_000_000, 100)
    main = _reload_main(monkeypatch, DOC_ZIP_MAX_ENTRIES="10",
                        DOC_ZIP_MAX_UNCOMPRESSED_BYTES="1000", DOC_ZIP_MAX_RATIO="0")
    assert (main.DOC_ZIP_MAX_ENTRIES, main.DOC_ZIP_MAX_UNCOMPRESSED_BYTES,
            main.DOC_ZIP_MAX_RATIO) == (10, 1000, 1)


def test_doc_convert_timeout_default_and_override(monkeypatch):
    assert _reload_main(monkeypatch, DOC_CONVERT_TIMEOUT=None).DOC_CONVERT_TIMEOUT == 45.0
    assert _reload_main(monkeypatch, DOC_CONVERT_TIMEOUT="7.5").DOC_CONVERT_TIMEOUT == 7.5


@pytest.mark.parametrize("name", ["DOC_CONVERT_TIMEOUT", "DOC_QUEUE_TIMEOUT"])
@pytest.mark.parametrize("value", ["0", "-1", "inf", "Infinity", "-inf", "nan"])
def test_doc_timeouts_must_be_finite_and_positive(monkeypatch, name, value):
    with pytest.raises(ValueError, match=name):
        _reload_main(monkeypatch, **{name: value})
    monkeypatch.delenv(name)
    _reload_main(monkeypatch)  # leave a loadable module for the next test


@pytest.mark.parametrize("name", ["INJECTION_SCAN_TIMEOUT", "INJECTION_CLASSIFIER_TIMEOUT"])
@pytest.mark.parametrize("value", ["0", "-1", "inf", "Infinity", "-inf", "nan"])
def test_injection_timeouts_must_be_finite_and_positive(monkeypatch, name, value):
    with pytest.raises(ValueError, match=name):
        _reload_main(monkeypatch, **{name: value})
    monkeypatch.delenv(name)
    _reload_main(monkeypatch)  # leave a loadable module for the next test


@pytest.mark.parametrize(
    "name", ["REQUEST_TIMEOUT", "ORIGIN_DEADLINE", "DNS_RESOLVE_TIMEOUT", "PLAYWRIGHT_TIMEOUT"])
@pytest.mark.parametrize("value", ["0", "-1", "inf", "nan"])
def test_fetch_timeouts_must_be_finite_and_positive(monkeypatch, name, value):
    """CONFIGURATION.md: numeric timeouts must be finite and > 0, refused at
    start. These four were parsed with bare float()/int(): DNS_RESOLVE_TIMEOUT=0
    made every URL a 403, and ORIGIN_DEADLINE=inf removed the drip-feed bound."""
    with pytest.raises(ValueError, match=name):
        _reload_main(monkeypatch, **{name: value})
    monkeypatch.delenv(name)
    _reload_main(monkeypatch)  # leave a loadable module for the next test


def test_fetch_timeout_defaults_and_overrides(monkeypatch):
    main = _reload_main(monkeypatch, REQUEST_TIMEOUT=None, ORIGIN_DEADLINE=None,
                        DNS_RESOLVE_TIMEOUT=None, PLAYWRIGHT_TIMEOUT=None)
    assert (main.REQUEST_TIMEOUT, main.ORIGIN_DEADLINE, main.DNS_RESOLVE_TIMEOUT,
            main.PLAYWRIGHT_TIMEOUT) == (15.0, 30.0, 5.0, 20000)
    assert isinstance(main.PLAYWRIGHT_TIMEOUT, int)
    main = _reload_main(monkeypatch, REQUEST_TIMEOUT="7.5", ORIGIN_DEADLINE="12",
                        DNS_RESOLVE_TIMEOUT="0.25", PLAYWRIGHT_TIMEOUT="1500")
    assert (main.REQUEST_TIMEOUT, main.ORIGIN_DEADLINE, main.DNS_RESOLVE_TIMEOUT,
            main.PLAYWRIGHT_TIMEOUT) == (7.5, 12.0, 0.25, 1500)
    for name in ("REQUEST_TIMEOUT", "ORIGIN_DEADLINE", "DNS_RESOLVE_TIMEOUT", "PLAYWRIGHT_TIMEOUT"):
        monkeypatch.delenv(name)
    _reload_main(monkeypatch)


@pytest.mark.parametrize("value", ["0", "-0.5", "1.01", "inf", "-inf", "nan"])
def test_classifier_threshold_must_be_a_similarity_in_unit_interval(monkeypatch, value):
    """Cosine similarity is at most 1, so a threshold of inf, nan or > 1
    silently disabled the classifier (``best >= threshold`` never true)."""
    with pytest.raises(ValueError, match="INJECTION_CLASSIFIER_THRESHOLD"):
        _reload_main(monkeypatch, INJECTION_CLASSIFIER_THRESHOLD=value)
    monkeypatch.delenv("INJECTION_CLASSIFIER_THRESHOLD")
    _reload_main(monkeypatch)


def test_injection_numeric_defaults_and_overrides(monkeypatch):
    main = _reload_main(monkeypatch, INJECTION_SCAN_TIMEOUT=None,
                        INJECTION_CLASSIFIER_TIMEOUT=None, INJECTION_CLASSIFIER_THRESHOLD=None)
    assert (main.INJECTION_SCAN_TIMEOUT, main.INJECTION_CLASSIFIER_TIMEOUT,
            main.INJECTION_CLASSIFIER_THRESHOLD) == (5.0, 3.0, 0.72)
    main = _reload_main(monkeypatch, INJECTION_SCAN_TIMEOUT="2.5",
                        INJECTION_CLASSIFIER_TIMEOUT="1.5", INJECTION_CLASSIFIER_THRESHOLD="1")
    assert (main.INJECTION_SCAN_TIMEOUT, main.INJECTION_CLASSIFIER_TIMEOUT,
            main.INJECTION_CLASSIFIER_THRESHOLD) == (2.5, 1.5, 1.0)


def test_doc_convert_concurrency_floor_one(monkeypatch):
    assert _reload_main(monkeypatch, DOC_CONVERT_CONCURRENCY=None).DOC_CONVERT_CONCURRENCY == 2
    assert _reload_main(monkeypatch, DOC_CONVERT_CONCURRENCY="0").DOC_CONVERT_CONCURRENCY == 1


def test_doc_convert_timeout_large_finite_value_still_converts_limits(monkeypatch):
    """A large but finite timeout loads and gives a finite CPU limit (the
    inf case is refused at import instead of failing every document)."""
    from app import documents

    main = _reload_main(monkeypatch, DOC_CONVERT_TIMEOUT="1e6")
    assert main.DOC_CONVERT_TIMEOUT == 1e6
    assert documents.cpu_soft_limit(main.DOC_CONVERT_TIMEOUT) == 1_000_005
    monkeypatch.delenv("DOC_CONVERT_TIMEOUT")
    _reload_main(monkeypatch)


def test_doc_queue_timeout_default(monkeypatch):
    assert _reload_main(monkeypatch, DOC_QUEUE_TIMEOUT=None).DOC_QUEUE_TIMEOUT == 10.0
    assert _reload_main(monkeypatch, DOC_QUEUE_TIMEOUT="0.5").DOC_QUEUE_TIMEOUT == 0.5


def test_doc_convert_memory_mb_floor_64(monkeypatch):
    assert _reload_main(monkeypatch, DOC_CONVERT_MEMORY_MB=None).DOC_CONVERT_MEMORY_MB == 512
    assert _reload_main(monkeypatch, DOC_CONVERT_MEMORY_MB="16").DOC_CONVERT_MEMORY_MB == 64
    assert _reload_main(monkeypatch, DOC_CONVERT_MEMORY_MB="768").DOC_CONVERT_MEMORY_MB == 768


def test_doc_max_output_bytes_default(monkeypatch):
    main = _reload_main(monkeypatch, DOC_MAX_OUTPUT_BYTES=None, INJECTION_MAX_SCAN_BYTES=None)
    assert main.DOC_MAX_OUTPUT_BYTES == 2_000_000
    assert main.DOC_MAX_OUTPUT_CLAMPED is False


def test_doc_max_output_bytes_clamped_and_warns(monkeypatch, inj_caplog):
    main = _reload_main(monkeypatch, INJECTION_MAX_SCAN_BYTES="500000",
                        DOC_MAX_OUTPUT_BYTES="5000000")
    assert main.DOC_MAX_OUTPUT_BYTES == 1_000_000
    main._log_startup_config()
    assert "warning=doc_max_output_clamped configured=5000000 effective=1000000" \
        in inj_caplog.text


def test_startup_logs_document_config(monkeypatch, inj_caplog):
    main = _reload_main(monkeypatch, DOC_CONVERSION="on", INJECTION_DETECTION="on",
                        MAX_DOC_BYTES="12345", DOC_CONVERT_CONCURRENCY="3")
    main._log_startup_config()
    text = inj_caplog.text
    assert "startup documents=on doc_conversion=on max_doc_bytes=12345" in text
    assert "doc_convert_concurrency=3" in text
    assert "doc_max_output_clamped" not in text


def test_compose_passes_the_example_settings_through_with_safe_defaults():
    """Every setting in .env.example reaches the service, and an unset or empty one
    (``:-``) keeps the default, so detection cannot be switched off by an empty line."""
    root = pathlib.Path(__file__).resolve().parents[1]
    passed = dict(re.findall(r'(?m)^      ([A-Z_]+): "\$\{\1:-(.*)\}"$', (root / "docker-compose.yml").read_text()))
    assert passed == {
        "INJECTION_DETECTION": "on",
        "INJECTION_ENVELOPE": "on",
        "INJECTION_TRUSTED_HOSTS": "",
        "INJECTION_CLASSIFIER": "off",
        "OLLAMA_BASE_URL": "http://172.19.0.1:11434",
        "DOC_CONVERSION": "on",
        "ORIGIN_BACKEND": "",
        "PLAYWRIGHT_ENABLED": "true",
    }
    example = set(re.findall(r"(?m)^(?:# )?([A-Z_]+)=", (root / ".env.example").read_text()))
    assert example == set(passed)
