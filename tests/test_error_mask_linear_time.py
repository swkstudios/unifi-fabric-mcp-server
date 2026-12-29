"""``mask_error_text`` runs in time linear in its input, without weakening the mask.

Every tool error passes through it (twice) under ``UNIFI_REDACT_SECRETS``, and an error
can echo a caller's argument in full, so one oversized bracket- or key-heavy string must
not hold the event loop for seconds. Shapes that defeat the linear scans are bounded by
a work budget: past it the text is withheld (fail closed), never returned unmasked.
"""

from __future__ import annotations

import json
import time

import pytest

from tests.cpu_scaling import SCALE, python_line_events
from unifi_fabric import redaction
from unifi_fabric.redaction import REDACTION_MASK, mask_error_text

#: Generous for a loaded CI runner; the unbounded masker took 16 s on 8,000 brackets.
LIMIT_SECONDS = 2.0
SECRET = "synthetic-secret-value-0001"


def _timed(text: str) -> tuple[str, float]:
    start = time.perf_counter()
    out = mask_error_text(text)
    return out, time.perf_counter() - start


@pytest.mark.parametrize(
    "text",
    [
        "(" * 8000,
        "{" * 8000,
        "[" * 8000,
        "[" * 4000 + "x" + "]" * 4000,
        "Invalid 'host' '" + "(" * 6000 + "\n'",
        "a=" * 8000,
        "a." * 8000 + "=v",
        'k=\\\\\\"' * 3000 + 'k=\\"' * 3000,
        "{'a': (" * 3000,
    ],
    ids=[
        "parens",
        "braces",
        "brackets",
        "balanced-invalid",
        "selector-echo",
        "bare-pairs",
        "dotted-key",
        "mixed-escape-quotes",
        "repr-openers",
    ],
)
def test_adversarial_error_text_is_masked_in_bounded_time(text: str) -> None:
    out, seconds = _timed(text)
    assert seconds < LIMIT_SECONDS, f"{seconds:.2f} s for {len(text)} chars"
    assert isinstance(out, str)


def test_the_time_grows_linearly() -> None:
    _, small = _timed("(" * 10000)
    _, large = _timed("(" * 40000)
    # Quadratic work would be 16x; allow noise well short of that.
    assert large < max(small, 0.05) * 8


def test_a_large_structured_error_is_still_masked_not_withheld() -> None:
    body = {"data": [{"name": f"row-{i}", "note": "x" * 40} for i in range(400)]}
    body["data"][200]["password"] = SECRET
    text = "HTTP 400 from PUT /v1/x: " + json.dumps(body)
    out, seconds = _timed(text)
    assert seconds < LIMIT_SECONDS
    assert SECRET not in out
    assert REDACTION_MASK in out
    assert "row-399" in out  # the diagnostics around the credential survive


def test_a_credential_after_an_unclosed_bracket_is_still_masked() -> None:
    out, _ = _timed("(" * 8000 + f" password={SECRET}")
    assert SECRET not in out


def _cpu(text: str) -> tuple[str, float]:
    start = time.process_time()
    out = mask_error_text(text)
    return out, time.process_time() - start


def _cpu_unchanged(pairs: int) -> float:
    """CPU seconds to mask ``pairs`` short pairs, which must come back unchanged."""
    text = "a=v " * pairs
    out, seconds = _cpu(text)
    assert out == text  # nothing credential-named: returned whole, not withheld
    return seconds


def test_many_short_pairs_scale_linearly_and_stay_unmasked() -> None:
    # Every key=value token of the fallback scan once copied the whole rest of the text:
    # 160,000 pairs took seconds and came back unchanged, never reaching the work bound.
    _cpu_unchanged(10_000)
    # Load only ever adds CPU time, so the lowest of interleaved readings is the cleanest.
    readings = [(_cpu_unchanged(40_000), _cpu_unchanged(320_000)) for _ in range(2)]
    small, large = map(min, zip(*readings, strict=True))
    # 8x the pairs: linear work grows about 8x, the quadratic copy about 35x.
    assert large < max(small, 0.01) * 16, readings


class _SliceCounter(str):
    """Counts the characters that indexing and slicing this string copy out."""

    copied = 0

    def __getitem__(self, key):
        part = super().__getitem__(key)
        self.copied += len(part)
        return part


def _value_scan_line_events(pairs: int) -> int:
    """Lines run to scan ``pairs`` pairs that reach the value slice, checking its copies."""
    # "a=v " leaves at the key filter. "a_token=1 " passes it, and an unquoted number under
    # a suffix-named key is never masked.
    text = _SliceCounter("a_token=1 " * pairs)
    out: list[str] = []
    events = python_line_events(
        redaction, lambda: out.append(redaction._fail_closed_error_text(text))
    )
    assert out == [text]
    assert pairs <= text.copied <= len(text), text.copied
    return events


def test_fallback_value_scan_stays_linear_without_a_clock() -> None:
    small, large = _value_scan_line_events(500), _value_scan_line_events(2_000)
    assert large <= SCALE * small, (small, large)


def test_a_credential_after_many_short_pairs_is_still_masked() -> None:
    out, _ = _cpu("a=v " * 160_000 + f"password={SECRET}")
    assert SECRET not in out
