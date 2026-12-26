"""Span-union allocation regression for the scrubber.

Count-oracle and decoded-token offset allocation tests live in sibling module
``test_secret_scrub_memory_oracle.py``.
"""

from __future__ import annotations

import pytest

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
