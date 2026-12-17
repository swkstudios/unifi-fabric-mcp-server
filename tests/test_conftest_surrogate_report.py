"""The report sanitizer in conftest keeps lone surrogates out of captured sections.

Tests that feed hostile text (a lone surrogate) through logging would otherwise put
text into ``report.sections`` that cannot be UTF-8 encoded, which crashes xdist's
serialization of the report.
"""

from __future__ import annotations

from tests.conftest import _sanitize_report, _surrogate_safe


def test_lone_surrogate_becomes_encodable_text() -> None:
    out = _surrogate_safe("lone\ud800 end")
    assert out == "lone\\ud800 end"
    out.encode("utf-8")


def test_clean_text_is_unchanged() -> None:
    text = "plain ünïcode ✓ text"
    assert _surrogate_safe(text) is text


def test_sections_are_sanitized_in_place() -> None:
    class R:
        sections = [("Captured log call", "bad\udfff"), ("Captured stdout call", "ok")]
        longrepr = "fail\ud800"

    r = R()
    _sanitize_report(r)
    assert r.sections == [("Captured log call", "bad\\udfff"), ("Captured stdout call", "ok")]
    assert r.longrepr == "fail\\ud800"
