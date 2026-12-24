"""Allocation regressions for the scrubber 1 MiB mixed body and span union.

The tracemalloc peak measurement runs in an untraced child interpreter
(tests/_untraced.py) with the same inputs and bounds, so it does not also pay for the
coverage tracer of the test run. Backslash-body and count-oracle/offset memory tests
live in sibling modules ``test_secret_scrub_memory_backslash.py`` and
``test_secret_scrub_memory_oracle.py``.
"""

from __future__ import annotations

import tracemalloc

import pytest

from tests import _untraced as untraced
from tests.test_secret_scrub_timing import family_text
from unifi_fabric import secret_scrub


@pytest.mark.parametrize(
    "spans",
    [
        [],
        [(0, 3)],
        [(0, 3)] * 100,
        [(0, 3), (3, 5)],
        [(0, 10), (2, 8)],
        [(8, 10), (0, 2), (1, 9)],
        [(4, 6), (2, 4), (6, 8)],
        [(4, 6), (0, 2), (1, 5), (8, 10)],
    ],
)
def test_span_union_preserves_duplicate_overlap_and_adjacency(spans):
    found = secret_scrub._SpanUnion(10)
    for span in spans:
        found.append(span)
    assert found.merged() == secret_scrub._merged(spans.copy())


def one_megabyte_mixed_peak():
    """Run in the untraced child (tests/_untraced.py): result type and peak bytes."""
    unit = family_text("mixed", 1024) + " "
    text = (unit * (1024 * 1024 // len(unit) + 1))[: 1024 * 1024]
    secret_scrub._memo_clear()
    tracemalloc.start()
    try:
        result = secret_scrub.scrub(text, ("A", "Key0123456789012345"))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return type(result).__name__, peak


def test_one_megabyte_mixed_body_has_bounded_allocation():
    result_type, peak = untraced.run("tests.test_secret_scrub_memory:one_megabyte_mixed_peak")
    assert result_type == "str"
    # Includes all bounded decoded views and whole-window search batches, but
    # excludes a tuple object graph for every match in every decoded view.
    assert peak < 160 * 1024 * 1024, peak
