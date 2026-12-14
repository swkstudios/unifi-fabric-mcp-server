"""The per-lane send counter of a console is bounded.

A caller chooses its ``X-UF-Lane`` label, so a long-running server (or a caller that
sends a new label on every request) must not grow one counter entry per label for ever.
The first ``MAX_LANE_LABELS`` distinct labels of a console are counted by name; every
later label is counted under one overflow entry, so the totals stay exact.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from unifi_fabric import pacing
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.lane import LANE_PATTERN, lane_scope

BASE = "https://api.ui.com"
CONSOLE = "AAAA11112222333344445555666677778888:1234567890"
ROUTE = f"/v1/connector/consoles/{CONSOLE}/proxy/network/integration/v1/sites"

#: The documented bound: this many labels by name, plus the overflow entry.
CAP = 256
OVERFLOW = "<other>"


class FakeTime:
    """A clock whose sleep advances it, installed as the pacer's time source."""

    def __init__(self, start: float = 5000.0) -> None:
        self.now = start

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += max(seconds, 0.0)


@pytest.fixture
def fake() -> FakeTime:
    clock = FakeTime()
    pacing.set_time_source(clock.clock, clock.sleep)
    return clock


async def _send(limiter: pacing.ConsoleLimiter, fake: FakeTime, labels: list[str]) -> None:
    for label in labels:
        await limiter.acquire(lane=label)
        fake.now += 1.0  # one send a second: never near the cap, so nothing waits


async def test_distinct_lane_labels_do_not_grow_the_counter_without_bound(fake: FakeTime) -> None:
    limiter = pacing.ConsoleLimiter()
    labels = [f"run{i}/unit" for i in range(5000)]
    await _send(limiter, fake, labels)
    by_lane = limiter.counters.by_lane
    assert len(by_lane) <= CAP + 1, len(by_lane)
    assert sum(by_lane.values()) == 5000  # every send is still counted once
    assert limiter.counters.sends == 5000


async def test_the_first_labels_keep_their_own_count_and_the_rest_share_one(
    fake: FakeTime,
) -> None:
    limiter = pacing.ConsoleLimiter()
    first = [f"run{i}/unit" for i in range(CAP)]
    await _send(limiter, fake, first + ["late1/unit", "late2/unit", "late1/unit"])
    await _send(limiter, fake, ["run0/unit", "run255/unit"])  # a named label keeps counting
    by_lane = limiter.counters.by_lane
    assert set(by_lane) == {*first, OVERFLOW}
    assert by_lane[OVERFLOW] == 3
    assert by_lane["run0/unit"] == 2 and by_lane["run255/unit"] == 2 and by_lane["run1/unit"] == 1
    assert pacing.MAX_LANE_LABELS == CAP and pacing.LANE_OVERFLOW == OVERFLOW


async def test_below_the_bound_nothing_changes(fake: FakeTime) -> None:
    limiter = pacing.ConsoleLimiter()
    await _send(limiter, fake, ["run7/unit-a", "run7/unit-a", "run7/unit-b"])
    await limiter.acquire()  # an untagged send is in no lane
    assert limiter.counters.by_lane == {"run7/unit-a": 2, "run7/unit-b": 1}
    assert limiter.counters.sends == 4


def test_the_overflow_entry_is_not_a_label_a_caller_can_send() -> None:
    assert LANE_PATTERN.fullmatch(OVERFLOW) is None


@respx.mock
async def test_the_client_path_is_bounded_too(fake: FakeTime) -> None:
    respx.get(BASE + ROUTE).mock(return_value=httpx.Response(200, json={}))
    client = UniFiClient(Settings(api_key="k" * 24))
    for index in range(CAP + 40):
        with lane_scope(f"run{index}/unit"):
            await client.get(ROUTE)
        fake.now += 1.0
    by_lane = pacing.limiter_for(CONSOLE).counters.by_lane
    assert len(by_lane) == CAP + 1
    assert by_lane[OVERFLOW] == 40
