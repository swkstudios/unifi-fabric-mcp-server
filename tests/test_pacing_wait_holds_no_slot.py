"""A console's pacing wait never holds a global concurrency slot.

``UNIFI_MAX_CONCURRENCY`` slots are shared by every upstream call. A request that waits
for one console's send budget (up to a minute) must wait outside them, so a throttled
console cannot stall Site Manager routes or other consoles. The send is still counted
when it leaves, so the per-console cap holds: an admitted request holds a pending
reservation until its headers leave, and one cancelled or failed before it left is not
counted.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import json
import multiprocessing
import os
from contextvars import copy_context
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from tools.harness import _stagel
from unifi_fabric import client as sdk
from unifi_fabric import pacing
from unifi_fabric.client import RateLimitError, UniFiClient, UniFiConnectionError, WriteNotSentError
from unifi_fabric.config import Settings
from unifi_fabric.families.clients.client_records import _set_client_fixed_ip
from unifi_fabric.families.devices._device_config import update_device_config
from unifi_fabric.read_only import ReadOnlyModeError
from unifi_fabric.shared_shapes._fixed_ip_precondition import (
    FixedIPPrecondition,
    fixed_ip_network_digest,
)

CONSOLE_A = "/v1/connector/consoles/AABBCCDDEEFF:1/proxy/network/integration/v1/sites"
CONSOLE_B = "/v1/connector/consoles/001122334455:2/proxy/network/integration/v1/sites"


@pytest.fixture(autouse=True)
def _fresh_limiters() -> Any:
    pacing.reset_registry()
    yield
    pacing.reset_registry()
    pacing.set_time_source()


def _client(transport: httpx.AsyncBaseTransport | None = None, **settings: Any) -> UniFiClient:
    client = UniFiClient(Settings(api_key="k" * 24, **settings))
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url,
        transport=transport
        or httpx.MockTransport(lambda _req: httpx.Response(200, json={"data": []})),
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    client._get_client = get_client  # type: ignore[method-assign]
    return client


async def _settle(done: Any, rounds: int = 500) -> None:
    """Let runnable tasks run until ``done()`` (a bounded number of loop turns)."""
    for _ in range(rounds):
        if done():
            return
        await asyncio.sleep(0)


@pytest.fixture
def _frozen_clock() -> Any:
    """A pacing clock that stands still, so a budget wait really waits."""

    async def sleep(_seconds: float) -> None:
        await asyncio.sleep(3600)

    pacing.set_time_source(clock=lambda: 1000.0, sleep=sleep)
    yield
    pacing.set_time_source()


@pytest.mark.usefixtures("_frozen_clock")
@pytest.mark.parametrize("other", ["/v1/hosts", CONSOLE_B])
async def test_a_throttled_console_does_not_stall_other_calls(other: str) -> None:
    client = _client(max_concurrency=1, connector_max_rpm=1)
    await client.get(CONSOLE_A)  # spends console A's one send for the next 60 s
    waiting = asyncio.create_task(client.get(CONSOLE_A))  # waits ~60 s for budget
    await asyncio.sleep(0.2)
    assert not waiting.done()
    try:
        # The only slot must be free for an unpaced route and for another console.
        call = asyncio.create_task(client.get(other))
        await _settle(call.done)
        assert call.done() and call.exception() is None
    finally:
        waiting.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await waiting
        await client.close()


async def test_the_send_is_stamped_and_counted_when_it_leaves() -> None:
    now = [1000.0]
    pacing.set_time_source(clock=lambda: now[0])
    try:
        limiter = pacing.limiter_for("AABBCCDDEEFF:1", 2)
        reservation = await limiter.reserve()
        # Admitted, not sent: it holds a place but is neither in the window nor counted.
        assert limiter.count() == 0 and limiter.counters.sends == 0
        now[0] += 90.0  # it waited longer than a window for a slot and a connection
        # A pending reservation never ages out, so it still holds its place.
        await limiter.reserve()  # the second of two places
        assert limiter._admission_wait(write=False, now=now[0]) > 0
        assert reservation.commit()
        assert not reservation.commit() and not reservation.release()  # settles once
        assert limiter.counters.sends == 1
        # Counted from the moment it left: still in the window 59 s after leaving.
        assert limiter.count(now[0] + 59.0) == 1
        assert limiter.count(now[0] + 61.0) == 0
    finally:
        pacing.set_time_source()


@pytest.mark.parametrize("write", [False, True])
async def test_fresh_reservation_rechecks_at_the_backoff_line(write: bool) -> None:
    now = [1000.0]
    unexpected_wait = AsyncMock(side_effect=AssertionError("budget should be open"))
    pacing.set_time_source(clock=lambda: now[0], sleep=unexpected_wait)
    limiter = pacing.ConsoleLimiter()
    limiter.note_429()
    if write:
        now[0] += pacing.WINDOW_SECONDS  # the hold ends and the cap climbs to 65
    limit = pacing.BACKOFF_FLOOR - 1  # 59 reads fit before the last available place
    if write:
        limit = pacing.BACKOFF_FLOOR + pacing.BACKOFF_CLIMB_PER_MINUTE - pacing.WRITE_RESERVE
    for _ in range(limit):
        await limiter.acquire()

    reservation = await limiter.reserve(write=write)
    assert reservation.still_admitted()
    assert reservation.release()
    assert limiter._pending == 0
    unexpected_wait.assert_not_awaited()


@pytest.fixture
def _bounded_admission_rechecks(monkeypatch: pytest.MonkeyPatch) -> None:
    original = pacing.Reservation.still_admitted
    rechecks = 0

    def bounded_recheck(reservation: pacing.Reservation) -> bool:
        nonlocal rechecks
        rechecks += 1
        assert rechecks <= 8, "admission retried indefinitely"
        return original(reservation)

    monkeypatch.setattr(pacing.Reservation, "still_admitted", bounded_recheck)


@pytest.mark.usefixtures("_bounded_admission_rechecks")
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_a_reservation_taken_again_counts_the_send_once(
    monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    monkeypatch.delenv("UNIFI_WRITE_EXCEPTIONS", raising=False)
    now = [1000.0]
    sleeps: list[float] = []
    client = _client(max_concurrency=1, connector_max_rpm=95)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", 95)
    still_admitted = pacing.Reservation.still_admitted

    async def sleep(delay: float) -> None:
        assert delay > 0 and not sleeps
        assert not client._semaphore.locked() and limiter._pending == 0
        sleeps.append(delay)
        now[0] += delay
        await asyncio.sleep(0)

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)
    prior_sends = pacing.BACKOFF_FLOOR if method == "GET" else 0
    for _ in range(prior_sends):
        await limiter.acquire()

    def recheck_after_429(reservation: pacing.Reservation) -> bool:
        if not limiter.counters.throttled_429:
            limiter.note_429()
            assert not still_admitted(reservation)
            # Model capacity reopening between the rejected recheck and the retry.
            now[0] += pacing.WINDOW_SECONDS
            return False
        return still_admitted(reservation)

    monkeypatch.setattr(pacing.Reservation, "still_admitted", recheck_after_429)
    try:
        if method == "GET":
            await client.get(CONSOLE_A)
        else:
            await client.post(CONSOLE_A, json={"name": "x"})
    finally:
        await client.close()
    assert sleeps == [pacing.PENDING_POLL_SECONDS]
    assert limiter.counters.sends == prior_sends + 1
    assert limiter.counters.write_sends == int(method == "POST")
    assert limiter._pending == 0


@pytest.mark.usefixtures("_bounded_admission_rechecks")
@pytest.mark.parametrize("method", ["POST", "GET"])
async def test_a_429_during_the_slot_wait_holds_the_queued_request(monkeypatch, method) -> None:
    # A 429 that another request receives while this one waits for a global slot (after
    # its console reservation) puts the console in backoff: a queued write must wait out
    # the 60 s hold like any write, never be sent inside it. A read below the lowered cap
    # is not delayed.
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    monkeypatch.delenv("UNIFI_WRITE_EXCEPTIONS", raising=False)
    now = [5000.0]
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += max(seconds, 0.0)

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)
    sent_at: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        sent_at.append(now[0])
        return httpx.Response(200, json={"data": []})

    client = UniFiClient(Settings(api_key="k" * 24, max_concurrency=1, connector_max_rpm=95))
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url, transport=httpx.MockTransport(handler)
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    client._get_client = get_client  # type: ignore[method-assign]
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", 95)
    reserve = limiter.reserve

    noted: list[float] = []

    async def reserve_then_429(**kwargs: Any) -> pacing.Reservation:
        reservation = await reserve(**kwargs)
        if not noted:  # another request's 429 lands while this one waits for a slot
            noted.append(now[0])
            limiter.note_429()
        return reservation

    if method == "POST":
        try_reserve = limiter.try_reserve

        def reserve_write_then_429(**kwargs):
            result = try_reserve(**kwargs)
            if result[1] is not None and not noted:
                noted.append(now[0])
                limiter.note_429()
            return result

        monkeypatch.setattr(limiter, "try_reserve", reserve_write_then_429)
    else:
        monkeypatch.setattr(limiter, "reserve", reserve_then_429)
    held_from = now[0]
    try:
        if method == "POST":
            await client.post(CONSOLE_A, json={"name": "x"})
        else:
            await client.get(CONSOLE_A)
    finally:
        await client.close()
        pacing.set_time_source()
    assert len(sent_at) == 1
    if method == "POST":
        assert len(sleeps) == 1 and sleeps[0] > 0
        assert sent_at[0] >= held_from + pacing.WINDOW_SECONDS
    else:
        assert sleeps == []
        assert sent_at[0] == held_from
    assert limiter.counters.sends == 1


@pytest.mark.parametrize("other", ["/v1/hosts", CONSOLE_B])
async def test_a_refused_reservation_waits_without_the_global_slot(monkeypatch, other) -> None:
    # A console-A write queues for the only slot without reserving. A 429 lands
    # meanwhile, so the write releases the slot and waits outside it.
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    monkeypatch.delenv("UNIFI_WRITE_EXCEPTIONS", raising=False)
    now = [1000.0]

    async def sleep(_seconds: float) -> None:
        await asyncio.Event().wait()  # a budget wait never ends during the test

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)
    client = _client(max_concurrency=1, connector_max_rpm=2)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", 2)
    await client._semaphore.acquire()  # a slow request holds the only slot
    queued = asyncio.create_task(client.post(CONSOLE_A, json={"name": "x"}))
    try:
        await _settle(lambda: limiter._writers_waiting == 1)
        assert not queued.done() and limiter._pending == 0
        limiter.note_429()
        client._semaphore.release()
        await _settle(lambda: limiter._pending == 0 and limiter._writers_waiting == 1)
        assert not queued.done() and limiter._writers_waiting == 1  # waits for budget
        call = asyncio.create_task(client.get(other))
        await _settle(call.done)
        assert call.done() and call.exception() is None
    finally:
        queued.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await queued
        await client.close()
        pacing.set_time_source()


def _fake_time(now: list[float], slept: list[float] | None = None) -> None:
    """Install a pacing clock whose sleep advances it (and records the wait)."""

    async def sleep(seconds: float) -> None:
        if slept is not None:
            slept.append(seconds)
        now[0] += max(seconds, 0.0)
        await asyncio.sleep(0)

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)


async def test_a_request_cancelled_before_it_left_is_not_counted() -> None:
    # Cap 1: a read cancelled while it waits for the global slot gives its place back,
    # so the next read leaves at once instead of sleeping a window for a send never made.
    now, slept, hits = [1000.0], [], []

    def handler(_request: httpx.Request) -> httpx.Response:
        hits.append(now[0])
        return httpx.Response(200, json={"data": []})

    _fake_time(now, slept)
    client = _client(httpx.MockTransport(handler), max_concurrency=1, connector_max_rpm=1)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", 1)
    try:
        await client._semaphore.acquire()  # a slow request holds the only slot
        waiting = asyncio.create_task(client.get(CONSOLE_A))
        await _settle(lambda: False, rounds=50)  # it reserves, then queues for the slot
        waiting.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await waiting
        client._semaphore.release()
        await client.get(CONSOLE_A)
    finally:
        await client.close()
        pacing.set_time_source()
    assert slept == [] and hits == [1000.0]
    assert limiter.counters.sends == 1


class _HeaderTraceTransport(httpx.AsyncBaseTransport):
    """Emits httpcore's header trace events; the first request waits at ``gate`` before
    its headers leave (a connection or pool wait inside the transport)."""

    def __init__(self, now: list[float]) -> None:
        self.now = now
        self.gate = asyncio.Event()
        self.entered = 0
        self.headers_at: list[float] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.entered += 1
        if self.entered == 1:
            await self.gate.wait()
        trace = request.extensions["trace"]
        await trace("http11.send_request_headers.started", {"request": request})
        self.headers_at.append(self.now[0])
        await trace("http11.send_request_headers.complete", {"request": request})
        return httpx.Response(200, json={"data": []})


async def test_a_send_is_counted_when_its_headers_leave_not_when_it_enters() -> None:
    # Cap 1: the first request waits a full window inside the transport before its
    # headers leave. The second must not be admitted into that window: the two header
    # sends are at least a window apart, and the limiter counts both.
    now = [1000.0]
    _fake_time(now)
    transport = _HeaderTraceTransport(now)
    client = _client(transport, max_concurrency=2, connector_max_rpm=1)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", 1)
    try:
        first = asyncio.create_task(client.get(CONSOLE_A))
        await _settle(lambda: transport.entered == 1)
        now[0] += pacing.WINDOW_SECONDS  # it waited a window for its connection
        second = asyncio.create_task(client.get(CONSOLE_A))
        await _settle(lambda: False, rounds=20)
        transport.gate.set()
        await asyncio.gather(first, second)
    finally:
        await client.close()
        pacing.set_time_source()
    early, late = sorted(transport.headers_at)
    assert late - early >= pacing.WINDOW_SECONDS
    assert limiter.counters.sends == 2 and limiter._pending == 0


@pytest.mark.parametrize(("error", "counted"), [(httpx.ConnectError, 0), (httpx.ReadError, 1)])
async def test_a_transport_failure_is_counted_only_once_the_request_left(error, counted) -> None:
    # A connect failure never left: its place is given back and the next read goes at
    # once. A read failure after the request left is a send and holds its window.
    now, slept, hits = [1000.0], [], []

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(now[0])
        if len(hits) == 1:
            raise error("synthetic transport failure", request=request)
        return httpx.Response(200, json={"data": []})

    _fake_time(now, slept)
    client = _client(httpx.MockTransport(handler), max_concurrency=1, connector_max_rpm=1)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", 1)
    try:
        with pytest.raises(UniFiConnectionError):
            await client.get(CONSOLE_A)
        assert limiter.counters.sends == counted and limiter._pending == 0
        await client.get(CONSOLE_A)
    finally:
        await client.close()
        pacing.set_time_source()
    assert slept == ([pacing.WINDOW_SECONDS] if counted else [])
    assert limiter.counters.sends == counted + 1


@pytest.fixture
def _allow_guarded_write(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    monkeypatch.delenv("UNIFI_WRITE_EXCEPTIONS", raising=False)
    monkeypatch.delenv("UNIFI_STAGEL_SEND_STATE", raising=False)


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("cap", [95, 1])
async def test_guarded_validation_progresses_when_capacity_opens(cap: int) -> None:
    console = "AABBCCDDEEFF:1"
    network = {
        "_id": "fixture-lan",
        "purpose": "corporate",
        "ip_subnet": "192.0.2.1/24",
        "dhcpd_enabled": False,
    }
    owner = {
        "_id": "fixture-user",
        "mac": "00:00:5e:00:53:42",
        "name": "Fixture client",
        "note": "Fixture ownership",
    }
    target = FixedIPPrecondition(
        console_id=console,
        site_slug="default",
        user_id=owner["_id"],
        mac="00005e005342",
        name=owner["name"],
        note=owner["note"],
        site_id="fixture-site",
        network_id=network["_id"],
        network_digest=fixed_ip_network_digest(network),
        fixed_ip="192.0.2.50",
    )
    registry = AsyncMock(
        resolve_key_for_host=AsyncMock(return_value=None),
        resolve_host_id=AsyncMock(return_value=console),
        resolve_site_slug=AsyncMock(return_value=target.site_slug),
        resolve_site_id=AsyncMock(return_value=target.site_id),
    )
    now = [1000.0]
    sends: list[tuple[str, str, float]] = []
    offsets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        sends.append((request.method, path, now[0]))
        if path == CONSOLE_A:
            return httpx.Response(200, json={"data": []})
        if path.endswith("/clients"):
            offset = int(request.url.params["offset"])
            offsets.append(offset)
            return httpx.Response(
                200, json={"offset": offset, "totalCount": 2, "data": [{"id": f"client-{offset}"}]}
            )
        if path.endswith("/stat/alluser"):
            rows = []
        elif path.endswith("/rest/networkconf/fixture-lan"):
            rows = [network]
        elif path.endswith("/rest/user") or path.endswith("/rest/user/fixture-user"):
            rows = [owner]
        else:
            raise AssertionError(path)
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": rows})

    _fake_time(now)
    client = _client(httpx.MockTransport(handler), max_concurrency=1, connector_max_rpm=cap)
    try:
        if cap == 95:
            for _ in range(90):
                await client.get(CONSOLE_A)
            now[0] += 59
        prior_sends = len(sends)
        await _set_client_fixed_ip(
            client,
            registry,
            console,
            target.site_id,
            target.user_id,
            target.fixed_ip,
            target.network_id,
            precondition=target,
        )
    finally:
        await client.close()
        pacing.set_time_source()
    guarded = sends[prior_sends:]
    assert offsets == [0, 1]
    assert [method for method, _, _ in guarded] == ["GET"] * 5 + ["PUT"]
    assert guarded[-1][1].endswith("/rest/user/fixture-user")
    assert guarded[-1][2] == (1060 if cap == 95 else 1300)
    for index, (_, _, moment) in enumerate(sends):
        assert (
            sum(stamp > moment - pacing.WINDOW_SECONDS for _, _, stamp in sends[: index + 1]) <= cap
        )
    limiter = pacing.limiter_for(console, cap)
    assert limiter.counters.sends == len(sends)
    assert limiter.counters.write_sends == 1 and limiter._pending == 0


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_guarded_validation_yields_to_a_queued_writer_at_one_rpm() -> None:
    now = [1000.0]
    writer_waiting = asyncio.Event()
    validation_waiting = asyncio.Event()
    reopen = asyncio.Event()
    sends: list[tuple[str, float]] = []
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", 1)
    writer: asyncio.Task[Any] | None = None

    async def sleep(seconds: float) -> None:
        if now[0] == 1000.0:
            (writer_waiting if asyncio.current_task() is writer else validation_waiting).set()
            await reopen.wait()
            now[0] = max(now[0], 1060.0)
        else:
            now[0] += seconds
        await asyncio.sleep(0)

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append((request.method, now[0]))
        return httpx.Response(200, json={"data": []})

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)
    client = _client(httpx.MockTransport(handler), max_concurrency=1, connector_max_rpm=1)

    async def validate() -> None:
        await client.get(CONSOLE_A)

    guarded = None
    try:
        await client.get(CONSOLE_A)
        writer = asyncio.create_task(client.post(CONSOLE_A, json={"name": "first"}))
        await _settle(writer_waiting.is_set)
        assert writer_waiting.is_set()
        guarded = asyncio.create_task(
            client.put(CONSOLE_A, json={"name": "second"}, before_send=validate)
        )
        await _settle(validation_waiting.is_set)
        assert validation_waiting.is_set() and not client._semaphore.locked()
        assert limiter._writers_waiting == 1 and limiter._pending == 0
        reopen.set()
        await _settle(guarded.done)
        assert guarded.done() and writer.done()
        await asyncio.gather(writer, guarded)
    finally:
        for task in (writer, guarded):
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        await client.close()
        pacing.set_time_source()
    assert [method for method, _ in sends] == ["GET", "POST", "GET", "GET", "PUT"]
    assert all(
        later - earlier >= 60 for (_, earlier), (_, later) in zip(sends, sends[1:], strict=False)
    )


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("other", ["/v1/hosts", CONSOLE_B])
async def test_guarded_validation_429_does_not_stall_other_calls(
    monkeypatch: pytest.MonkeyPatch, other: str
) -> None:
    now = [1000.0]
    backing_off = asyncio.Event()
    resume = asyncio.Event()
    sleeps: list[float] = []
    sends: list[tuple[str, str]] = []
    yield_to_loop = asyncio.sleep

    async def fake_backoff(seconds: float) -> None:
        if seconds == 0:
            await yield_to_loop(0)
            return
        sleeps.append(seconds)
        backing_off.set()
        await resume.wait()
        now[0] += seconds

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append((request.method, request.url.path))
        if len(sends) == 1:
            return httpx.Response(429, headers={"Retry-After": "5"})
        return httpx.Response(200, json={"data": []})

    monkeypatch.setattr(sdk.asyncio, "sleep", fake_backoff)
    _fake_time(now)
    client = _client(httpx.MockTransport(handler), max_concurrency=1)

    async def validate() -> None:
        await client.get(CONSOLE_A)

    write = asyncio.create_task(
        client.put(CONSOLE_A, json={"name": "fixture"}, before_send=validate)
    )
    other_call = None
    try:
        await _settle(backing_off.is_set)
        assert backing_off.is_set()
        other_call = asyncio.create_task(client.get(other))
        await _settle(other_call.done)
        assert other_call.done() and await other_call == {"data": []}
        assert not write.done()
        resume.set()
        await _settle(write.done)
        assert write.done()
        await write
    finally:
        for task in (write, other_call):
            if task is not None and not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        await client.close()
        pacing.set_time_source()
    assert sleeps == [5.0]
    assert sends == [("GET", CONSOLE_A), ("GET", other), ("GET", CONSOLE_A), ("PUT", CONSOLE_A)]


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("exhausted", [False, True])
async def test_guarded_write_rechecks_evidence_and_disposition_at_handoff(
    exhausted: bool,
) -> None:
    # Interleaved reads are harmless. A peer mutation during each validation
    # advances the evidence version and exhausts the three-validation limit.
    sends: list[str] = []
    validations = 0

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append(request.method)
        return httpx.Response(200, json={"data": []})

    _fake_time([1000.0])
    client = _client(httpx.MockTransport(handler), max_concurrency=1)
    peer = _client(httpx.MockTransport(handler), max_concurrency=1)

    peer_context = copy_context()

    async def validate() -> None:
        nonlocal validations
        validations += 1
        await client.get(CONSOLE_A)
        if exhausted:
            await asyncio.create_task(peer.post(CONSOLE_A, json={}), context=peer_context)
        else:
            await asyncio.create_task(peer.get(CONSOLE_A), context=peer_context)

    try:
        if exhausted:
            with pytest.raises(WriteNotSentError, match="exhausted.*superseded") as caught:
                await client.put(CONSOLE_A, json={}, before_send=validate)
            assert caught.value.reason == "evidence-superseded"
            assert validations == 3 and sends == ["GET", "POST"] * 3
        else:
            await client.put(CONSOLE_A, json={}, before_send=validate)
            assert validations == 1 and sends == ["GET", "GET", "PUT"]
    finally:
        await client.close()
        await peer.close()


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("failure", ["before_headers", "after_headers", "second_header_start"])
async def test_guarded_device_put_uses_observed_header_disposition(failure: str) -> None:
    after_headers = failure != "before_headers"
    now = [1000.0]
    _fake_time(now)
    puts = 0
    read_after = AsyncMock(side_effect=AssertionError("unexpected read-back"))

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"data": []})
        nonlocal puts
        puts += 1
        trace = request.extensions["trace"]
        await trace("http11.send_request_headers.started", {"request": request})
        if after_headers:
            await trace("http11.send_request_headers.complete", {})
        if failure == "second_header_start":
            await trace("http11.send_request_headers.started", {"request": request})
        raise httpx.ConnectError("synthetic transport result", request=request)

    client = _client(httpx.MockTransport(handler), max_concurrency=1)

    async def validate() -> None:
        await client.get(CONSOLE_A)

    try:
        expected = UniFiConnectionError if after_headers else WriteNotSentError
        with pytest.raises(expected) as error:
            await update_device_config(
                client,
                CONSOLE_A,
                {"name": "before"},
                {"name": "after"},
                {"name": "after"},
                read_after,
                lambda _before, _after: {},
                key=None,
                before_send=validate,
            )
        if after_headers:
            assert error.value.request_sent is True
    finally:
        await client.close()
        pacing.set_time_source()
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")
    assert puts == 1
    assert limiter.counters.write_sends == int(after_headers) and limiter._pending == 0


@pytest.mark.usefixtures("_allow_guarded_write", "_bounded_admission_rechecks")
@pytest.mark.parametrize("cap", [1, 95])
async def test_guarded_write_readmits_after_429_at_header_handoff(cap: int) -> None:
    now = [1000.0]
    slept: list[float] = []
    validations = 0
    attempts = 0
    handoffs: list[float] = []
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", cap)
    peer = _client(httpx.MockTransport(lambda _request: httpx.Response(429)), connector_max_rpm=cap)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT":
            nonlocal attempts
            attempts += 1
            assert attempts <= 2
            if attempts == 1:
                if cap == 1:
                    # At cap 1, the pending writer excludes a new local read.
                    limiter.note_429()
                else:
                    # A peer's HTTP response sets the shared hold through the SDK.
                    with pytest.raises(RateLimitError):
                        await peer.request("GET", CONSOLE_A, max_retries=0)
            trace = request.extensions["trace"]
            await trace("http11.send_request_headers.started", {"request": request})
            handoffs.append(now[0])
            await trace("http11.send_request_headers.complete", {})
        return httpx.Response(200, json={"data": []})

    client = _client(httpx.MockTransport(handler), max_concurrency=1, connector_max_rpm=cap)

    async def sleep(delay: float) -> None:
        assert delay > 0 and len(slept) < 2
        assert not client._semaphore.locked() and limiter._pending == 0
        slept.append(delay)
        now[0] += delay
        await asyncio.sleep(0)

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)

    async def validate() -> None:
        nonlocal validations
        validations += 1
        await client.get(CONSOLE_A)

    try:
        await client.put(CONSOLE_A, json={"name": "fixture"}, before_send=validate)
    finally:
        await client.close()
        await peer.close()
    assert validations == 1 and attempts == 2
    assert slept == ([60, 60] if cap == 1 else [60])
    assert limiter.counters.waited_seconds == sum(slept)
    assert handoffs == ([1120] if cap == 1 else [1060])
    assert limiter.counters.throttled_429 == 1
    assert limiter.counters.sends == (2 if cap == 1 else 3)
    assert limiter.counters.write_sends == 1 and limiter._pending == 0


async def test_stagel_durable_call_does_not_retry_a_cancelled_worker_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shield = asyncio.shield
    awaits = 0

    async def bounded_shield(future: asyncio.Future[Any]) -> Any:
        nonlocal awaits
        awaits += 1
        assert awaits <= 2, "retried a completed authority worker"
        return await shield(future)

    def cancel_worker() -> None:
        raise asyncio.CancelledError("fixture worker result")

    monkeypatch.setattr(sdk.asyncio, "shield", bounded_shield)
    with pytest.raises(asyncio.CancelledError, match="fixture worker result"):
        await _stagel._stagel_durable_call(cancel_worker)


async def test_stagel_async_handoff_waits_between_pending_response_probes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(
        state, "pending-response", "GET", "/fixture", reserved=True
    )
    fence = _stagel._stagel_response_fence(state, boundary.run_id)
    pending_response = _stagel._stagel_pending_response
    yield_to_loop = asyncio.sleep
    probes = 0
    waits: list[float] = []

    def bounded_probe(*args: Any, **kwargs: Any) -> bool:
        nonlocal probes
        probes += 1
        assert probes <= 4, "polled the same Stage L receipt without a wait"
        return pending_response(*args, **kwargs)

    async def settle_during_wait(delay: float) -> None:
        assert delay > 0 and not waits
        waits.append(delay)
        await yield_to_loop(0)
        _stagel._stagel_settle_response_fence(state, fence)

    monkeypatch.setattr(_stagel, "_stagel_pending_response", bounded_probe)
    monkeypatch.setattr(sdk.asyncio, "sleep", settle_during_wait)
    try:
        await boundary.aenter()
        assert boundary.seen_send and waits == [_stagel._STAGEL_LOCK_RETRY]
    finally:
        boundary.close()


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("stage_wait", ["reservation", "handoff"])
async def test_stagel_validation_wait_releases_global_slot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, stage_wait: str
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    now = [1000.0]
    waiting = asyncio.Event()
    resume = asyncio.Event()
    sends: list[tuple[str, str]] = []
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")

    async def pause() -> None:
        waiting.set()
        await resume.wait()

    if stage_wait == "reservation":
        acquire = _stagel.acquire_stagel_send_slot

        async def pause_first_reservation(path: str, **kwargs: Any) -> float | None:
            if not waiting.is_set():
                await pause()
            return await acquire(path, **kwargs)

        monkeypatch.setattr(_stagel, "acquire_stagel_send_slot", pause_first_reservation)
    else:
        enter = _stagel._StageLSendBoundary.enter
        yield_to_loop = asyncio.sleep

        def defer_validation_handoff(
            boundary: _stagel._StageLSendBoundary, *, blocking: bool = True
        ) -> float | None:
            if boundary.path == CONSOLE_A and not waiting.is_set():
                assert not blocking
                raise sdk._SendAdmissionChanged("fixture authority contention", wait=1)
            return enter(boundary, blocking=blocking)

        async def pause_at_handoff(delay: float) -> None:
            if delay == 0:
                await yield_to_loop(0)
            else:
                await pause()

        monkeypatch.setattr(_stagel._StageLSendBoundary, "enter", defer_validation_handoff)
        monkeypatch.setattr(pacing, "sleep", pause_at_handoff)

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append((request.method, request.url.path))
        return httpx.Response(200, json={"data": []})

    _fake_time(now)
    client = _client(httpx.MockTransport(handler), max_concurrency=1)

    async def validate() -> None:
        await client.get(CONSOLE_A)

    guarded = asyncio.create_task(
        client.put(CONSOLE_A, json={"name": "fixture"}, before_send=validate)
    )
    unrelated = None
    try:
        await _settle(lambda: waiting.is_set() or guarded.done())
        assert waiting.is_set()
        assert not client._semaphore.locked() and limiter._pending == 0
        with _stagel._stagel_state(state) as authority:
            assert authority is not None and not authority["sends"]
        unrelated = asyncio.create_task(client.get("/v1/sites"))
        await unrelated
        assert sends == [("GET", "/v1/sites")]
        resume.set()
        await guarded
    finally:
        for task in (guarded, unrelated):
            if task is not None and not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        await client.close()
        pacing.set_time_source()
    assert sends == [("GET", "/v1/sites"), ("GET", CONSOLE_A), ("PUT", CONSOLE_A)]


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_stagel_guarded_writer_wait_leaves_the_80th_logical_place_free(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, _stagel_checkpoint_clock
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    now, _ = _stagel_checkpoint_clock
    stamp = now[0]
    for _ in range(78):
        assert _stagel._try_stagel_send_slot(state, now=stamp) == 0

    waiting = asyncio.Event()
    sends = []

    async def sleep(delay: float) -> None:
        assert delay == pacing.WINDOW_SECONDS
        waiting.set()
        await asyncio.Event().wait()

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append((request.method, request.url.path))
        return httpx.Response(200, json={"data": []})

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)
    client = _client(httpx.MockTransport(handler), max_concurrency=1, connector_max_rpm=1)
    # The first lookup fixes the cap for the process-wide console limiter.
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", client._settings.connector_max_rpm)
    assert limiter.max_rpm == 1

    async def validate() -> None:
        await client.get(CONSOLE_A)

    guarded = asyncio.create_task(client.put(CONSOLE_A, json={}, before_send=validate))
    unrelated = None
    try:
        # Stage L persists response evidence on an executor thread. Synchronize on
        # the guard reaching its pacing wait or finishing, whichever comes first.
        waiter = asyncio.create_task(waiting.wait())
        try:
            await asyncio.wait((waiter, guarded), return_when=asyncio.FIRST_COMPLETED)
            if guarded.done():
                await guarded
            assert waiter.done() and not guarded.done()
        finally:
            waiter.cancel()
            await asyncio.gather(waiter, return_exceptions=True)
        assert not client._semaphore.locked()
        assert limiter._pending == 0 and limiter._writers_waiting == 1
        with _stagel._stagel_state(state) as authority:
            assert authority is not None and len(authority["sends"]) == 79
        unrelated = asyncio.create_task(client.get(CONSOLE_B))
        await unrelated
        with _stagel._stagel_state(state) as authority:
            assert authority is not None and len(authority["sends"]) == 80
        assert sends == [("GET", CONSOLE_A), ("GET", CONSOLE_B)]
    finally:
        tasks = [task for task in (guarded, unrelated) if task is not None]
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await client.close()
        pacing.set_time_source()


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_guarded_writer_revalidates_after_a_second_client_changes_target() -> None:
    now = [1000.0]
    waiting, changed = asyncio.Event(), asyncio.Event()
    target = "original"
    sends: list[tuple[str, float]] = []
    validation_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal target
        sends.append((request.method, now[0]))
        if request.method != "GET":
            target = "changed"
        return httpx.Response(200, json={"target": target})

    _fake_time(now)
    first = _client(httpx.MockTransport(handler), connector_max_rpm=1)
    second = _client(httpx.MockTransport(handler), connector_max_rpm=1)

    async def validate() -> None:
        nonlocal validation_calls
        validation_calls += 1
        response = await first.get(CONSOLE_A)
        if response["target"] != "original":
            raise ValueError("guarded target changed")
        waiting.set()
        await changed.wait()

    guarded = asyncio.create_task(first.put(CONSOLE_A, json={}, before_send=validate))
    try:
        await _settle(lambda: waiting.is_set() or guarded.done())
        assert waiting.is_set()
        # The peer sends while validation is still outside the sequencer.
        alias = CONSOLE_A.replace("AABBCCDDEEFF:1", "aabbccddeeff%3A1")
        await second.post(alias, json={})
        changed.set()
        with pytest.raises(WriteNotSentError, match="guarded target changed"):
            await guarded
        assert validation_calls == 2
        assert sends == [("GET", 1000.0), ("POST", 1060.0), ("GET", 1120.0)]
    finally:
        guarded.cancel()
        await asyncio.gather(guarded, return_exceptions=True)
        await first.close()
        await second.close()


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_stagel_unsettled_mutations_do_not_refuse_another_console(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    now, slept = [1000.0], []
    _fake_time(now, slept)
    clock = SimpleNamespace(
        monotonic=pacing.monotonic, monotonic_ns=sdk.time.monotonic_ns, time=sdk.time.time
    )
    monkeypatch.setattr(sdk, "time", clock)
    monkeypatch.setattr(_stagel, "time", clock)
    probe = _stagel._try_stagel_send_slot

    def probe_with_clock(*args, **kwargs):
        return probe(*args, **(kwargs | {"_clock": pacing.monotonic}))

    monkeypatch.setattr(_stagel, "_try_stagel_send_slot", probe_with_clock)
    # The 80 records must exist at one instant, so the burst sub-window is the whole window.
    monkeypatch.setattr(_stagel, "_STAGEL_BURST_PARTS", 1)
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.url.path))
        return httpx.Response(202 if request.url.path == CONSOLE_A else 200, json={})

    client = _client(httpx.MockTransport(handler), max_concurrency=1)

    async def validate() -> None:
        await client.get(CONSOLE_B)

    try:
        # These serial 202 responses filled every entry in the old 80-record map.
        for _ in range(80):
            assert (await client.request("PUT", CONSOLE_A, json={})).status_code == 202
        now[0] += 66  # Both rolling send windows have expired.
        assert (
            await client.request("PUT", CONSOLE_B, json={}, before_send=validate)
        ).status_code == 200
        assert sent == [("PUT", CONSOLE_A)] * 80 + [("GET", CONSOLE_B), ("PUT", CONSOLE_B)]
        assert slept == []
        with _stagel._stagel_state(state) as authority:
            console_a = _stagel._mutation_console_identity("AABBCCDDEEFF:1")
            console_b = _stagel._mutation_console_identity("001122334455:2")
            assert _stagel._stagel_mutation_evidence(state, authority, console_a) == (
                0,
                False,
                True,
            )
            version, pending, unreconciled = _stagel._stagel_mutation_evidence(
                state, authority, console_b
            )
            assert version > 0 and not pending and not unreconciled
    finally:
        await client.close()


@pytest.fixture
def _stagel_checkpoint_clock(monkeypatch: pytest.MonkeyPatch):
    now, slept = [1000.0], []
    _fake_time(now, slept)
    clock = SimpleNamespace(
        monotonic=pacing.monotonic, monotonic_ns=sdk.time.monotonic_ns, time=sdk.time.time
    )
    monkeypatch.setattr(sdk, "time", clock)
    monkeypatch.setattr(_stagel, "time", clock)
    probe = _stagel._try_stagel_send_slot

    def probe_with_clock(*args, **kwargs):
        return probe(*args, **(kwargs | {"_clock": pacing.monotonic}))

    monkeypatch.setattr(_stagel, "_try_stagel_send_slot", probe_with_clock)
    return now, slept


def _encode_stagel_seed_record(record: dict[str, Any]) -> bytes:
    encode = getattr(_stagel, "_stagel_encode_record", None)
    if encode is not None:
        return encode(record)
    # R6 (4bd3fd6c) uses this same encoding inline in _stagel_append_record.
    return (json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _seed_stagel_settled_history(state: Path, limit: int) -> None:
    """Fill the legacy journal below limit with complete console A mutation pairs."""
    snapshot = json.loads(state.read_bytes())
    lock = Path(str(state) + ".lock")
    console = _stagel._mutation_console_identity("AABBCCDDEEFF:1")
    size = lock.stat().st_size
    with lock.open("ab") as journal:
        while True:
            candidate = dict(snapshot)
            identity = f"{snapshot['generation']:032x}"
            pair = b""
            for disposition in ("started", "settled"):
                mutation = [console, identity, disposition]
                candidate["generation"] += 1
                generation = candidate["generation"]
                candidate["mutation_digest"] = _stagel._stagel_mutation_digest(
                    candidate.get("mutation_digest"), generation, mutation
                )
                pair += _encode_stagel_seed_record(
                    {
                        "generation": generation,
                        "digest": _stagel._stagel_digest(candidate),
                        "stopped": None,
                        "mutation": mutation,
                    }
                )
            if size + len(pair) >= limit:
                break
            size += journal.write(pair)
            snapshot = candidate
    state.write_bytes(json.dumps(snapshot, separators=(",", ":")).encode("ascii"))


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("seed_mib", [8, 16])
async def test_stagel_mutation_history_does_not_exhaust_shared_authority(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, _stagel_checkpoint_clock, seed_mib: int
) -> None:
    now, slept = _stagel_checkpoint_clock
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    lock = state.with_suffix(".json.lock")
    journal = state.with_suffix(".json.journal")
    limit = seed_mib * 1024 * 1024
    _seed_stagel_settled_history(state, limit)
    assert 0 < limit - lock.stat().st_size < 512
    assert not journal.exists()
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.url.path))
        return httpx.Response(200, json={})

    client = _client(httpx.MockTransport(handler), max_concurrency=1)

    async def validate() -> None:
        await client.get(CONSOLE_B)

    try:
        now[0] += 61
        # The first read crosses 8 MiB or compacts the legacy journal near 16 MiB.
        assert await client.get(CONSOLE_B) == {}
        assert await client.put(CONSOLE_B, json={}, before_send=validate) == {}
        assert sent == [("GET", CONSOLE_B), ("GET", CONSOLE_B), ("PUT", CONSOLE_B)]
        assert slept == []
        assert lock.stat().st_size == 65 + _stagel._STAGEL_JOURNAL_ANCHOR_SIZE
        assert journal.stat().st_size < 8192
    finally:
        await client.close()


def _publish_stagel_mutations(state: Path, *events: tuple[str, str, str]) -> None:
    with _stagel._stagel_state(state) as authority:
        assert authority is not None
        for event in events:
            _stagel._stagel_publish_event(state, authority, mutation=event)


def _force_stagel_checkpoint(monkeypatch: pytest.MonkeyPatch, state: Path) -> Path:
    journal = Path(str(state) + ".journal")
    source = journal if journal.exists() else Path(str(state) + ".lock")
    monkeypatch.setattr(_stagel, "_STAGEL_JOURNAL_COMPACT_AT", source.stat().st_size - 1)
    return journal


def test_stagel_checkpoint_preserves_live_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, _stagel_checkpoint_clock
) -> None:
    def unsupported_xattr(*args, **kwargs):
        raise OSError(errno.EOPNOTSUPP, "user xattrs unavailable")

    monkeypatch.setattr(sdk.os, "getxattr", unsupported_xattr)
    monkeypatch.setattr(sdk.os, "setxattr", unsupported_xattr)
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    a, b, c = ("a" * 32, "b" * 32, "c" * 32)
    settled, unresolved, pending_a, pending_c = (f"{n:032x}" for n in range(1, 5))
    _publish_stagel_mutations(
        state,
        (a, settled, "started"),
        (a, settled, "settled"),
        (b, settled, "started"),
        (b, settled, "settled"),
        (b, unresolved, "started"),
        (b, unresolved, "unresolved"),
        (a, pending_a, "started"),
        (c, pending_c, "started"),
    )
    pre_stop = state.read_bytes()
    first_stop = _stagel.trip_stagel_event(state, "residue")
    boundary = _stagel._StageLSendBoundary(state, "preserved-receipt")
    settled_fence = _stagel._stagel_response_fence(state, boundary.run_id)
    _stagel._stagel_settle_response_fence(state, settled_fence)
    fence = _stagel._stagel_response_fence(
        state, boundary.run_id, lock_identity=boundary.lock_identity
    )
    assert _stagel._stagel_pending_response(state, boundary.run_id)
    snapshot = state.read_bytes()

    journal = _force_stagel_checkpoint(monkeypatch, state)
    assert _stagel.read_stagel_stop(state, required=True) == first_stop
    assert state.read_bytes() == snapshot
    assert _stagel.trip_stagel_event(state, "cleanup-failure") == first_stop
    run_id, base = journal.read_bytes().splitlines()
    checkpoint = json.loads(base)
    assert run_id.decode() == boundary.run_id
    assert checkpoint["witness"] == {
        "generation": 9,
        "digest": _stagel._stagel_digest(json.loads(snapshot)),
        "stopped": first_stop,
        "mutation_digest": json.loads(snapshot)["mutation_digest"],
    }
    assert checkpoint["receipts"] == [fence[-1]]
    assert checkpoint["pending"] == [[a, pending_a], [c, pending_c]]
    assert checkpoint["unresolved"] == [b]
    assert checkpoint["versions"] == {a: 2, b: 4}
    with _stagel._stagel_state(state) as authority:
        assert _stagel._stagel_mutation_evidence(state, authority, a) == (2, True, False)
        assert _stagel._stagel_mutation_evidence(state, authority, b) == (4, False, True)
        assert _stagel._stagel_mutation_evidence(state, authority, c) == (0, True, False)
    assert _stagel._stagel_pending_response(state, boundary.run_id)
    _stagel._stagel_settle_response_fence(state, fence)
    assert not _stagel._stagel_pending_response(state, boundary.run_id)
    with pytest.raises(_stagel.StageLIdentityError, match="lost or already settled"):
        _stagel._stagel_settle_response_fence(state, settled_fence)
    _publish_stagel_mutations(state, (c, pending_c, "settled"))
    with _stagel._stagel_state(state) as authority:
        assert _stagel._stagel_mutation_evidence(state, authority, c) == (10, False, False)

    state.write_bytes(pre_stop)
    with pytest.raises(_stagel.StageLProgressError) as rollback:
        _stagel.stagel_authority_evidence(state)
    assert rollback.value.stop == first_stop


def test_stagel_checkpoint_interruption_leaves_original_journal_readable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, _stagel_checkpoint_clock
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    _seed_stagel_settled_history(state, 2048)
    generation = json.loads(state.read_bytes())["generation"]
    lock = Path(str(state) + ".lock")
    old = lock.read_bytes()
    journal = _force_stagel_checkpoint(monkeypatch, state)
    replace = sdk.os.replace
    interrupted = False

    def interrupt(source, destination):
        nonlocal interrupted
        if Path(destination) != journal:
            return replace(source, destination)
        assert len(Path(source).read_bytes().splitlines()) == 2
        assert Path(source).stat().st_size < len(old)
        interrupted = True
        raise SystemExit("interrupted before rename")

    with monkeypatch.context() as patch:
        patch.setattr(sdk.os, "replace", interrupt)
        with pytest.raises(SystemExit, match="interrupted before rename"):
            _stagel.stagel_authority_evidence(state)
    assert interrupted
    staged = lock.read_bytes()
    assert staged.startswith(old)
    assert len(staged) == len(old) + _stagel._STAGEL_JOURNAL_ANCHOR_SIZE
    assert not journal.exists()
    monkeypatch.setattr(_stagel, "_STAGEL_JOURNAL_COMPACT_AT", len(old))
    assert _stagel.stagel_authority_evidence(state)["generation"] == generation
    assert not journal.exists()
    assert lock.read_bytes() == old


@pytest.mark.parametrize("remove_journal", [False, True])
def test_stagel_checkpoint_missing_commitment_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, remove_journal: bool
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    _seed_stagel_settled_history(state, 2048)
    lock = state.with_suffix(".json.lock")
    inode = lock.stat().st_ino
    journal = _force_stagel_checkpoint(monkeypatch, state)
    evidence = _stagel.stagel_authority_evidence(state)
    commitment = state.with_suffix(".json.commit")
    assert commitment.stat().st_mode & 0o777 == 0o600
    assert lock.stat().st_ino == inode
    assert lock.stat().st_size == 65 + _stagel._STAGEL_JOURNAL_ANCHOR_SIZE
    assert commitment.read_bytes().splitlines()[0] == evidence["run_id"].encode("ascii")
    commitment.unlink()
    if remove_journal:
        journal.unlink()
    with pytest.raises(_stagel.StageLProgressError, match="authority journal commitment missing"):
        _stagel.stagel_authority_evidence(state, remember=False)
    assert not commitment.exists()


def test_stagel_checkpoint_recovers_after_rename_before_final_commitment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    _seed_stagel_settled_history(state, 2048)
    snapshot = state.read_bytes()
    generation = json.loads(snapshot)["generation"]
    lock = state.with_suffix(".json.lock")
    lock_info = lock.stat()
    journal = _force_stagel_checkpoint(monkeypatch, state)
    commitment = state.with_suffix(".json.commit")
    replace = sdk.os.replace
    interrupted = False

    def interrupt(source, destination):
        nonlocal interrupted
        replace(source, destination)
        if Path(destination) == journal:
            interrupted = True
            raise SystemExit("interrupted after rename")

    with monkeypatch.context() as patch:
        patch.setattr(sdk.os, "replace", interrupt)
        with pytest.raises(SystemExit, match="interrupted after rename"):
            _stagel.stagel_authority_evidence(state)

    assert interrupted
    assert lock.stat().st_size == lock_info.st_size + _stagel._STAGEL_JOURNAL_ANCHOR_SIZE
    assert journal.stat().st_size < lock_info.st_size
    intent = commitment.read_bytes().splitlines()
    assert len(intent) == 3
    assert intent[1] == b"legacy"
    assert _stagel.stagel_authority_evidence(state)["generation"] == generation
    assert state.read_bytes() == snapshot
    assert commitment.read_bytes().splitlines() == [intent[0], intent[2]]
    assert lock.stat().st_ino == lock_info.st_ino
    assert lock.stat().st_size == 65 + _stagel._STAGEL_JOURNAL_ANCHOR_SIZE
    console = _stagel._mutation_console_identity("AABBCCDDEEFF:1")
    with _stagel._stagel_state(state) as authority:
        assert _stagel._stagel_mutation_evidence(state, authority, console) == (
            generation,
            False,
            False,
        )


def _cold_stagel_send(state, result):
    with result:
        boundary = _stagel._StageLSendBoundary(state, "cold-checkpoint-reader", "GET", CONSOLE_B)
        reason = ""
        try:
            boundary.enter()
        except _stagel.StageLProgressError as error:
            reason = str(error)
        finally:
            boundary.close()
        result.send((int(boundary.seen_send), reason))


def test_stagel_cold_reader_rejects_older_checkpoint_pair_with_pending_response(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    _seed_stagel_settled_history(state, 2048)
    journal = _force_stagel_checkpoint(monkeypatch, state)
    evidence = _stagel.stagel_authority_evidence(state)
    snapshot = state.read_bytes()
    commitment = state.with_suffix(".json.commit")
    old_commitment = commitment.read_bytes()
    old_base = json.loads(journal.read_bytes().splitlines()[1])
    assert old_base["receipts"] == []

    # Grow the old tail using a settled receipt, without changing the snapshot.
    settled = _stagel._stagel_response_fence(state, evidence["run_id"])
    _stagel._stagel_settle_response_fence(state, settled)
    assert not _stagel._stagel_pending_response(state, evidence["run_id"])
    archived = tmp_path / "previous.journal"
    replace = sdk.os.replace

    def preserve(source, destination):
        if Path(destination) == journal:
            # Keep the genuine inode named in the old commitment. Once the
            # rename completes, the archived name is its only link.
            sdk.os.link(journal, archived)
        replace(source, destination)

    _force_stagel_checkpoint(monkeypatch, state)
    with monkeypatch.context() as patch:
        patch.setattr(sdk.os, "replace", preserve)
        assert _stagel.stagel_authority_evidence(state)["generation"] == evidence["generation"]
    new_base = json.loads(journal.read_bytes().splitlines()[1])
    assert new_base["witness"] == old_base["witness"]
    assert archived.stat().st_nlink == 1
    _stagel._stagel_response_fence(state, evidence["run_id"])
    assert state.read_bytes() == snapshot
    assert _stagel._stagel_pending_response(state, evidence["run_id"])

    replace(archived, journal)
    commitment.write_bytes(old_commitment)
    context = multiprocessing.get_context("spawn")
    reader, writer = context.Pipe(duplex=False)
    child = context.Process(target=_cold_stagel_send, args=(state, writer))
    child.start()
    writer.close()
    try:
        with reader:
            sends, reason = reader.recv()
    finally:
        child.join()
    assert child.exitcode == 0
    assert sends == 0
    assert "authority journal commitment does not match lock" in reason


def test_stagel_guard_versions_remain_monotonic_across_checkpoints(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, _stagel_checkpoint_clock
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    console = _stagel._mutation_console_identity("001122334455:2")
    first, second = "1" * 32, "2" * 32
    _publish_stagel_mutations(state, (console, first, "started"), (console, first, "settled"))
    with _stagel._stagel_state(state) as authority:
        version, _, _ = _stagel._stagel_mutation_evidence(state, authority, console)
    assert version == 2
    journal = _force_stagel_checkpoint(monkeypatch, state)

    def guarded(observation, expected):
        return _stagel._StageLSendBoundary(
            state,
            observation,
            "PUT",
            CONSOLE_B,
            reserved=True,
            expected_mutation_version=expected,
            guarded=True,
        )

    same = guarded("same-version", version)
    try:
        assert same.enter() is None and same.seen_send
    finally:
        same.close()
    assert journal.exists()
    prior_checkpoint = journal.read_bytes()
    _publish_stagel_mutations(state, (console, second, "started"), (console, second, "settled"))
    old = journal.read_bytes()
    _force_stagel_checkpoint(monkeypatch, state)
    stale = guarded("stale-version", version)
    with pytest.raises(sdk._WriteEvidenceChanged, match="superseded"):
        stale.enter()
    assert not stale.seen_send
    assert journal.read_bytes() != old
    with _stagel._stagel_state(state) as authority:
        assert _stagel._stagel_mutation_evidence(state, authority, console) == (4, False, False)
    updated = guarded("updated-version", 4)
    try:
        assert updated.enter() is None and updated.seen_send
    finally:
        updated.close()
    info = journal.stat()
    journal.write_bytes(prior_checkpoint)
    # A coarse filesystem clock can leave size and times unchanged; force the re-read.
    os.utime(journal, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))
    with pytest.raises(_stagel.StageLProgressError, match="history rollback"):
        _stagel.stagel_authority_evidence(state)


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_stagel_earlier_validation_read_cannot_be_superseded_between_reads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    target = "original"
    sends = []

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append(request.method)
        return httpx.Response(200, json={"target": target})

    client = _client(httpx.MockTransport(handler))

    async def validate() -> None:
        nonlocal target
        response = await client.get(CONSOLE_A)
        if response["target"] != "original":
            raise ValueError("guarded target changed")
        if target == "original":
            # Use the other participant's authority directly so it shares the
            # durable fence, without notifying the SDK's process-local limiter.
            peer = _stagel._StageLSendBoundary(state, "peer", "POST", CONSOLE_A, mutation=True)
            peer.enter()
            target = "changed"
            peer.finish_send()
            peer.record_response(200)
        await client.get(CONSOLE_A)

    try:
        with pytest.raises(WriteNotSentError, match="guarded target changed"):
            await client.put(CONSOLE_A, json={}, before_send=validate)
        assert sends == ["GET", "GET"]
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("stage_l", [False, True])
async def test_four_capacity_denials_do_not_spend_guard_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, stage_l: bool
) -> None:
    if stage_l:
        state = tmp_path / "state.json"
        _stagel.provision_stagel_state(state)
        monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))

    now = [1000.0]
    waits: list[float] = []
    sends: list[str] = []
    _fake_time(now, waits)

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append(request.method)
        return httpx.Response(200, json={"data": []})

    client = _client(httpx.MockTransport(handler), max_concurrency=1)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")
    reserve = limiter.try_reserve
    denials = 0

    def deny_writes(**kwargs):
        nonlocal denials
        if kwargs["write"] and denials < 4:
            denials += 1
            return 1.0, None
        return reserve(**kwargs)

    async def validate() -> None:
        await client.get(CONSOLE_A)

    monkeypatch.setattr(limiter, "try_reserve", deny_writes)
    try:
        await client.put(CONSOLE_A, json={}, before_send=validate)
        assert denials == 4 and waits == [1.0] * 4
        assert sends == ["GET", "PUT"]
        assert limiter.counters.write_sends == 1 and limiter._pending == 0
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_stagel_busy_authority_clears_at_preflight_and_handoff(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import fcntl

    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    lock_path = tmp_path / "state.json.lock"
    probe = _stagel._try_stagel_send_slot
    enter = _stagel._StageLSendBoundary.enter
    sends: list[str] = []
    busy_at: list[str] = []
    now = [1000.0]
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", 1)

    async def sleep(delay: float) -> None:
        assert not client._semaphore.locked() and limiter._pending == 0
        now[0] += delay
        await asyncio.sleep(0)

    def busy_preflight(path, **kwargs):
        if sends == ["GET"] and not busy_at:
            busy_at.append("preflight")
            with lock_path.open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return probe(path, **kwargs)
        return probe(path, **kwargs)

    def busy_handoff(boundary, *, blocking=True):
        if boundary.method == "PUT" and busy_at == ["preflight"]:
            busy_at.append("handoff")
            assert not blocking
            with lock_path.open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return enter(boundary, blocking=False)
        return enter(boundary, blocking=blocking)

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append(request.method)
        return httpx.Response(200, json={"data": []})

    async def validate() -> None:
        await client.get(CONSOLE_A)

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)
    client = _client(httpx.MockTransport(handler), max_concurrency=1, connector_max_rpm=1)
    monkeypatch.setattr(_stagel, "_try_stagel_send_slot", busy_preflight)
    monkeypatch.setattr(_stagel._StageLSendBoundary, "enter", busy_handoff)
    try:
        await client.put(CONSOLE_A, json={}, before_send=validate)
        assert busy_at == ["preflight", "handoff"] and sends == ["GET", "PUT"]
        assert now[0] >= 1060.0
        with _stagel._stagel_state(state) as authority:
            assert authority is not None
            assert len(authority["sends"]) == len(authority["actual_sends"]) == 2
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize(
    "mode", ["complete", "cancel-before", "cancel-after", "cancel-after-proxy"]
)
async def test_two_clients_sequence_only_the_origin_mutation_headers(mode: str) -> None:
    first_paused, first_release, second_validated = (
        asyncio.Event(),
        asyncio.Event(),
        asyncio.Event(),
    )
    sends: list[str] = []
    validations = 0
    _fake_time([1000.0])
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")

    async def handle_first(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={})
        trace = request.extensions["trace"]
        if mode == "cancel-after-proxy":
            await trace(
                "http11.send_request_headers.started",
                {"request": httpx.Request("CONNECT", "https://fixture.invalid")},
            )
            await trace("http11.send_request_headers.complete", {})
        elif mode != "cancel-before":
            await trace("http11.send_request_headers.started", {"request": request})
        first_paused.set()
        await first_release.wait()
        sends.append("first")
        await trace("http11.send_request_headers.complete", {})
        return httpx.Response(200, json={})

    def handle_second(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT":
            sends.append("second")
        return httpx.Response(200, json={})

    first = _client(httpx.MockTransport(handle_first))
    second = _client(httpx.MockTransport(handle_second))

    async def validate_first() -> None:
        await first.get(CONSOLE_A)

    async def validate_second() -> None:
        nonlocal validations
        validations += 1
        await second.get(CONSOLE_A)
        second_validated.set()

    task_a = asyncio.create_task(first.put(CONSOLE_A, json={}, before_send=validate_first))
    task_b = None
    try:
        await _settle(lambda: first_paused.is_set() or task_a.done())
        assert first_paused.is_set()
        # This encoded prefix can still reach the same console upstream.
        alias = CONSOLE_A.replace("/connector/", "/%63onnector/")
        task_b = asyncio.create_task(second.put(alias, json={}, before_send=validate_second))
        await _settle(lambda: second_validated.is_set() or task_b.done())
        assert second_validated.is_set() and not task_b.done() and sends == []
        assert limiter.mutation_version == 0 and limiter.counters.write_sends == 0
        if mode == "complete":
            first_release.set()
            await task_a
        else:
            task_a.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task_a
        await task_b
        # Headers that may have left supersede the evidence, so the second write reads again.
        superseded = mode in ("complete", "cancel-after")
        assert validations == (2 if superseded else 1)
        assert limiter.mutation_version == (2 if superseded else 1)
        assert sends == (["first", "second"] if mode == "complete" else ["second"])
        assert limiter.counters.write_sends == len(sends) and limiter._pending == 0
    finally:
        tasks = [task for task in (task_a, task_b) if task is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await first.close()
        await second.close()


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("outcome", [202, 408, 502, 503, 504, "mid-send", "no-response"])
async def test_uncertain_write_is_logged_and_leaves_the_console_usable(
    outcome: int | str, caplog: pytest.LogCaptureFixture
) -> None:
    now = [1000.0]
    _fake_time(now)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")
    sends: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        sends.append(request.method)
        if len(sends) > 1:
            return httpx.Response(200, json={})
        if isinstance(outcome, int):
            return httpx.Response(outcome, json={})
        trace = request.extensions["trace"]
        await trace("http11.send_request_headers.started", {"request": request})
        if outcome == "mid-send":
            error = httpx.WriteError("connection lost")
            await trace("http11.send_request_headers.failed", {"exception": error})
            raise error
        await trace("http11.send_request_headers.complete", {})
        raise httpx.ReadError("connection lost")

    client = _client(httpx.MockTransport(handler))

    async def validate() -> None:
        await client.get(CONSOLE_A)

    try:
        write = client.put(f"{CONSOLE_A}?q=query-value", json={"name": "body-value"})
        if outcome == 202:
            await write
        else:
            with pytest.raises((UniFiConnectionError, sdk.UniFiHTTPError)):
                await write
        assert limiter.mutation_version == 1

        await client.put(CONSOLE_A, json={}, before_send=validate)
        assert sends == ["PUT", "GET", "PUT"]
        assert limiter.mutation_version == 2
        now[0] += pacing.WINDOW_SECONDS
        assert limiter._idle(now[0])

        [message] = [
            record.getMessage()
            for record in caplog.records
            if "write outcome unknown" in record.getMessage()
        ]
        reason = f"HTTP {outcome}" if isinstance(outcome, int) else "no response"
        assert "console=AABBCCDDEEFF:1 method=PUT" in message
        assert f"path={CONSOLE_A} reason={reason};" in message
        assert "query-value" not in message and "body-value" not in message
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("audit", [False, True])
async def test_uncertain_write_log_needs_logging_or_audit_and_hides_secrets(
    audit: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    # A logger no handler serves would reach stderr through logging.lastResort.
    monkeypatch.setattr(sdk._logger, "propagate", False)
    settings = {"audit_log": str(tmp_path / "audit.log")} if audit else {}
    client = _client(httpx.MockTransport(lambda _request: httpx.Response(202, json={})), **settings)
    secret = client._settings.api_key
    try:
        await client.put(f"{CONSOLE_A}/{secret}?token={secret}", json={"password": secret})
    finally:
        await client.close()
    err = capfd.readouterr().err
    assert ("write outcome unknown" in err) is audit
    assert str(secret) not in err and "token" not in err and "password" not in err


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("secret", ["123456?tail-of-the-secret", "123456?tail of the secret"])
async def test_uncertain_write_log_hides_a_secret_spanning_the_query(
    secret: str, caplog: pytest.LogCaptureFixture
) -> None:
    client = _client(httpx.MockTransport(lambda _request: httpx.Response(202, json={})))
    client._settings.api_key = secret
    try:
        # The part before the "?" looks like an id, so only the whole-secret check hides it.
        await client.put(f"{CONSOLE_A}/{secret}", json={})
    finally:
        await client.close()
    [message] = [m for m in caplog.messages if "write outcome unknown" in m]
    assert "path=*** " in message
    assert "123456" not in message and "tail" not in message


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_stagel_uncertain_write_still_requires_reconciliation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    _fake_time([1000.0])
    sends: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append(request.method)
        return httpx.Response(202 if request.method == "PUT" else 200, json={})

    client = _client(httpx.MockTransport(handler))

    async def validate() -> None:
        await client.get(CONSOLE_A)

    try:
        await client.put(CONSOLE_A, json={})
        # The second pass drops the process-local latch, so the durable journal refuses.
        for _ in range(2):
            with pytest.raises(WriteNotSentError, match="requires reconciliation") as refused:
                await client.put(CONSOLE_A, json={}, before_send=validate)
            assert refused.value.reason == "mutation-unreconciled"
            for step in ("Confirm", "stop every participant", "fresh", "UNIFI_STAGEL_SEND_STATE"):
                assert step in str(refused.value)
            pacing.reset_registry()
        assert sends == ["PUT", "GET", "GET"]
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_guard_capacity_deadline_proves_zero_puts() -> None:
    sends: list[str] = []
    now = [1000.0]
    _fake_time(now)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")

    def handler(request: httpx.Request) -> httpx.Response:
        sends.append(request.method)
        return httpx.Response(200, json={})

    client = _client(httpx.MockTransport(handler))
    initial = limiter.admission_wait

    def blocked_writer(*, write):
        return 60.0 if write else initial(write=write)

    async def validate() -> None:
        await client.get(CONSOLE_A)

    limiter.admission_wait = blocked_writer
    try:
        with pytest.raises(WriteNotSentError) as caught:
            await client.put(CONSOLE_A, json={}, before_send=validate)
        assert caught.value.reason == "capacity-deadline"
        assert now[0] == 1000.0 + sdk.GUARD_CAPACITY_SECONDS
        assert sends == ["GET"] and limiter.counters.write_sends == 0
        assert not client._semaphore.locked() and limiter._pending == 0
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_validation_retry_after_does_not_spend_get_or_guard_attempts(monkeypatch) -> None:
    now = [1000.0]
    _fake_time(now)
    reads = 0
    writes = 0
    validations = 0
    yield_to_loop = asyncio.sleep

    async def advance(delay: float) -> None:
        now[0] += delay
        await yield_to_loop(0)

    def handler(request):
        nonlocal reads, writes
        if request.method == "GET":
            reads += 1
            if reads <= 4:
                return httpx.Response(429, headers={"Retry-After": "5"})
        else:
            writes += 1
        return httpx.Response(200, json={})

    client = _client(httpx.MockTransport(handler))

    async def validate() -> None:
        nonlocal validations
        validations += 1
        await client.request("GET", CONSOLE_A, max_retries=0)

    monkeypatch.setattr(sdk.asyncio, "sleep", advance)
    try:
        await client.put(CONSOLE_A, json={}, before_send=validate)
        assert (validations, reads, writes) == (1, 5, 1)
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("started", [False, True])
async def test_guard_deadline_releases_stalled_origin_transport(monkeypatch, started: bool) -> None:
    scope = asyncio.timeout(None)
    _fake_time([1000.0])
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")

    def fake_deadline(seconds: float) -> asyncio.Timeout:
        assert seconds == sdk.GUARD_CAPACITY_SECONDS
        return scope

    async def handler(request):
        if request.method == "GET":
            return httpx.Response(200, json={})
        if started:
            await request.extensions["trace"](
                "http11.send_request_headers.started", {"request": request}
            )
        loop = asyncio.get_running_loop()
        loop.call_soon(scope.reschedule, loop.time())
        await asyncio.Event().wait()
        raise AssertionError("The transport should have been cancelled")

    client = _client(httpx.MockTransport(handler))

    async def validate() -> None:
        await client.get(CONSOLE_A)

    monkeypatch.setattr(sdk.asyncio, "timeout", fake_deadline)
    try:
        expected = UniFiConnectionError if started else WriteNotSentError
        with pytest.raises(expected) as caught:
            await client.put(CONSOLE_A, json={}, before_send=validate)
        if started:
            assert caught.value.request_sent is True
        else:
            assert caught.value.reason == "capacity-deadline"
        assert limiter.mutation_version == int(started)
        assert limiter.counters.write_sends == 0 and limiter._pending == 0
        assert not client._semaphore.locked()
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
async def test_action_get_uses_configured_wire_path(monkeypatch) -> None:
    prefix = "/v1/connector/consoles/AABBCCDDEEFF:1/proxy/protect/api"
    seen = []
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")

    async def respond(request):
        assert limiter._writers_waiting == 1
        trace = request.extensions["trace"]
        await trace("http11.send_request_headers.started", {"request": request})
        await trace("http11.send_request_headers.complete", {})
        seen.append(request.url.path)
        return httpx.Response(429)

    client = _client(
        httpx.MockTransport(respond),
        api_base_url=f"https://fixture.invalid{prefix}",
    )
    path = "/cameras/fixture/disable-control"
    try:
        with monkeypatch.context() as deny:
            deny.setenv("UNIFI_WRITE_POLICY", "deny")
            with pytest.raises(ReadOnlyModeError):
                await client.request("GET", path)
        assert not seen
        with pytest.raises(sdk.RateLimitError):
            await client.request("GET", path, max_retries=2)
        assert seen == [prefix + path]
        assert limiter.counters.write_sends == 1
    finally:
        await client.close()


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("stage_l", [False, True])
async def test_native_header_construction_rejection_keeps_proven_unsent(
    monkeypatch, tmp_path, stage_l
) -> None:
    seen = []
    connections = set()

    async def serve(reader, writer):
        try:
            try:
                headers = await reader.readuntil(b"\r\n\r\n")
            except asyncio.IncompleteReadError as exc:
                assert exc.partial == b""
                return
            first, *fields = headers.split(b"\r\n")
            seen.append(first.split()[0])
            for field in fields:
                if field.lower().startswith(b"content-length:"):
                    await reader.readexactly(int(field.split(b":", 1)[1]))
                    break
            writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    def accept(reader, writer):
        connections.add(asyncio.create_task(serve(reader, writer)))

    listener = await asyncio.start_server(accept, "127.0.0.1")
    port = listener.sockets[0].getsockname()[1]
    client = sdk.UniFiClient(
        Settings(api_key="fixture-key", api_base_url=f"http://127.0.0.1:{port}")
    )
    limiter = pacing.limiter_for("AABBCCDDEEFF:1")
    state = tmp_path / "authority.json"
    if stage_l:
        _stagel.provision_stagel_state(state)
        monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))

    async def validate():
        await client.get(CONSOLE_A)

    try:
        with pytest.raises(UniFiConnectionError) as rejected:
            await client.request(
                "PUT", CONSOLE_A, json={}, accept="invalid\nvalue", before_send=validate
            )
        assert rejected.value.request_sent is False
        assert seen == [b"GET"] and limiter.mutation_version == 0
        if stage_l:
            with _stagel._stagel_state(state) as authority:
                assert "stopped" not in authority
                console = _stagel._mutation_console_identity("AABBCCDDEEFF:1")
                assert _stagel._stagel_mutation_evidence(state, authority, console) == (
                    0,
                    False,
                    False,
                )
                assert len(authority["actual_sends"]) == 1
        await client.request("PUT", CONSOLE_A, json={}, before_send=validate)
        assert seen == [b"GET", b"GET", b"PUT"]
        assert limiter.counters.write_sends == 1
    finally:
        await client.close()
        listener.close()
        await listener.wait_closed()
        await asyncio.gather(*connections)


@pytest.mark.usefixtures("_allow_guarded_write")
@pytest.mark.parametrize("cap", [pacing.DEFAULT_MAX_RPM, 1])
async def test_two_writers_keep_priority_during_sequence_wait_and_release_it_to_revalidate(
    cap,
) -> None:
    now = [1000.0]
    _fake_time(now)
    limiter = pacing.limiter_for("AABBCCDDEEFF:1", cap)
    validated, register, started, finish = (asyncio.Event() for _ in range(4))
    validation_count = 0
    sends = []

    async def handler(request):
        if request.method == "POST":
            trace = request.extensions["trace"]
            await trace("http11.send_request_headers.started", {"request": request})
            started.set()
            await finish.wait()
            await trace("http11.send_request_headers.complete", {})
        sends.append(request.method)
        return httpx.Response(200, json={})

    client = _client(httpx.MockTransport(handler), connector_max_rpm=cap)
    for _ in range(max(cap - 6, 0)):
        await limiter.acquire()

    async def validate():
        nonlocal validation_count
        validation_count += 1
        assert limiter._writers_waiting == 0
        if validation_count == 2:
            now[0] += pacing.WINDOW_SECONDS
        await client.get(CONSOLE_A)
        if validation_count == 1:
            validated.set()
            await register.wait()
        elif cap == 1:
            now[0] += pacing.WINDOW_SECONDS

    second = asyncio.create_task(client.put(CONSOLE_A, json={}, before_send=validate))
    first = None
    try:
        await _settle(lambda: validated.is_set() or second.done())
        assert validated.is_set()
        if cap == 1:
            now[0] += pacing.WINDOW_SECONDS
        first = asyncio.create_task(client.post(CONSOLE_A, json={}))
        await _settle(lambda: started.is_set() or first.done())
        assert started.is_set() and limiter._writers_waiting == 0
        register.set()
        await _settle(lambda: limiter._writers_waiting or second.done())
        assert limiter._writers_waiting == 1
        assert limiter.admission_wait(write=False) > 0
        finish.set()
        await asyncio.gather(first, second)
        assert validation_count == 2
        assert sends == ["GET", "POST", "GET", "PUT"]
        assert limiter._writers_waiting == 0
    finally:
        tasks = [task for task in (first, second) if task is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await client.close()
