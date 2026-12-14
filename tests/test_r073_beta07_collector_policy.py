"""CD-L24: finite poll counts preserve uncapped defaults and opt-in signals."""

from unittest.mock import AsyncMock

import pytest

from unifi_fabric.families.protect import protect


@pytest.mark.parametrize("poll_count", [0, 101])
@pytest.mark.parametrize("name", ["collect_protect_events", "collect_protect_device_changes"])
async def test_poll_range_refuses_before_resolution(name, poll_count):
    registry = AsyncMock()
    with pytest.raises(ValueError, match="poll_count"):
        await getattr(protect, name)(AsyncMock(), registry, "example", poll_count=poll_count)
    registry.resolve_host_id.assert_not_awaited()
    registry.resolve_key_for_host.assert_not_awaited()


@pytest.mark.parametrize("opt_in", [False, True])
async def test_default_completes_polls_and_opt_in_signals_truncation(monkeypatch, opt_in):
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "host-001"
    records = [{"id": f"event-{n}"} for n in range(1001)]
    poll = AsyncMock(return_value={"items": records, "incomplete": False})
    monkeypatch.setattr(protect, "collect_offset", poll)
    monkeypatch.setattr(protect, "_sleep", AsyncMock())
    kwargs = {"max_events": 2} if opt_in else {}
    result = await protect.collect_protect_events(
        AsyncMock(), registry, "example", poll_count=2, poll_interval_seconds=0, **kwargs
    )
    assert len(result["result"]) == 1001
    assert result["_truncated"] is opt_in
    assert result["_polls"] == poll.await_count == (1 if opt_in else 2)
