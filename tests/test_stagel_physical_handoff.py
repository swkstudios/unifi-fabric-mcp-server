"""Stage L physical handoff: request accounting follows the physical send, and every handoff
failure path stays bounded and deterministic.
"""

from __future__ import annotations

import asyncio
import copy
import io
import json
import logging
import multiprocessing
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

import unifi_fabric.client as sdk
from tools.harness import _stagel
from unifi_fabric import pacing, policy
from unifi_fabric.client import UniFiClient, UniFiConnectionError
from unifi_fabric.config import Settings


# ---- Folded from tests/test_r073_slfix_boundary_extra.py: Deterministic coverage of the Stage L
#   physical handoff and failure paths.
def _request():
    return {"request": httpx.Request("GET", "https://fixture.invalid/fixture")}


def test_sync_trace_reserves_budget_and_refuses_send_81(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    for index in range(80):
        boundary = _stagel.stagel_sync_trace(state, f"sync-{index}")
        try:
            boundary("http11.send_request_headers.started", _request())
            boundary("http11.send_request_headers.complete", {})
        finally:
            boundary.close()
    boundary = _stagel.stagel_sync_trace(state, "sync-81")
    try:
        with pytest.raises(RuntimeError, match="budget unavailable"):
            boundary("http11.send_request_headers.started", _request())
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert len(payload["sends"]) == len(payload["actual_sends"]) == 80
    assert "stopped" not in payload


async def test_async_trace_holds_boundary_and_deduplicates_header_response(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "physical", "GET", "/fixture")
    try:
        await boundary.trace("http11.send_request_headers.started", _request())
        assert _stagel._try_stagel_send_slot(state) > 0
        with pytest.raises(RuntimeError, match="async event API"):
            _stagel.trip_stagel_event(state, "cleanup-failure")
        await boundary.trace("http11.send_request_headers.complete", {})
        await boundary.trace(
            "http11.receive_response_headers.complete",
            {"return_value": (b"HTTP/1.1", 200, b"OK", [])},
        )
        _stagel.record_stagel_response(state, "GET", 200, "/fixture", observation_id="physical")
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert len(payload["actual_sends"]) == len(payload["responses"]) == 1


async def test_cancelled_async_entry_closes_late_thread_owner(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "cancelled", "GET", "/fixture")
    started, finished = threading.Event(), threading.Event()
    original_enter = boundary.enter
    original_worker = boundary._enter_worker

    def enter():
        started.set()
        original_enter()

    def worker():
        try:
            original_worker()
        finally:
            finished.set()

    boundary.enter = enter
    boundary._enter_worker = worker
    with _stagel._stagel_state(state):
        task = asyncio.create_task(boundary.aenter())
        await asyncio.to_thread(started.wait)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        boundary.close()
    await asyncio.to_thread(finished.wait)
    assert _stagel._try_stagel_send_slot(state) == 0
    assert os.fspath(state) not in _stagel._STAGEL_ACTIVE_BOUNDARIES


async def test_cancelled_header_write_finally_releases_boundary(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "write", "GET", "/fixture")
    entered = asyncio.Event()
    blocked = asyncio.Event()

    async def send():
        try:
            await boundary.trace("http11.send_request_headers.started", _request())
            entered.set()
            await blocked.wait()
        finally:
            boundary.close()

    task = asyncio.create_task(send())
    await entered.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _stagel._try_stagel_send_slot(state) == 0


async def test_sdk_rejects_unknown_transport_before_handoff(tmp_path: Path, monkeypatch):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    sent = []

    class UnknownTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            sent.append(request)
            return httpx.Response(200, json={})

    http = httpx.AsyncClient(base_url="https://fixture.invalid", transport=UnknownTransport())
    client = sdk.UniFiClient(Settings(api_key="x" * 24))

    async def get_client(_key):
        return http

    monkeypatch.setattr(client, "_get_client", get_client)
    try:
        with pytest.raises(ValueError, match="guarded native or mock"):
            await client.get("/fixture")
    finally:
        await http.aclose()
        await client.close()
    assert not sent
    assert "actual_sends" not in json.loads(state.read_text())


def test_delayed_response_detects_an_earlier_rolling_peak(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    for index in range(88):
        assert (
            _stagel.record_stagel_response(
                state, "GET", 200, "/fixture", now=100.0, observation_id=f"old-{index}"
            )
            is None
        )
    for moment in (159.0, 200.0):
        assert (
            _stagel.record_stagel_response(
                state, "GET", 200, "/fixture", now=moment, observation_id=f"later-{moment}"
            )
            is None
        )
    stop = _stagel.record_stagel_response(
        state, "GET", 200, "/fixture", now=150.0, observation_id="delayed"
    )
    assert stop == {"reason_code": "response-window"}
    events = json.loads(state.read_text())["responses"]
    assert [event[0] for event in events] == sorted(event[0] for event in events)


def test_response_delayed_beyond_retained_certainty_fails_closed(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    _stagel.record_stagel_response(state, "GET", 200, "/fixture", now=200, observation_id="latest")
    stop = _stagel.record_stagel_response(
        state, "GET", 200, "/fixture", now=139, observation_id="too-late"
    )
    assert stop == {"reason_code": "binding-failure"}


def test_runtime_publication_failure_poisoned_original(tmp_path: Path, monkeypatch):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)

    def fail(*args, **kwargs):
        raise RuntimeError("atomic replacement unavailable")

    monkeypatch.setattr(_stagel, "_stagel_atomic_write", fail)
    with pytest.raises(RuntimeError, match="replacement unavailable"):
        _stagel.record_stagel_response(state, "GET", 503, "/fixture")
    assert state.read_bytes() == b""
    with pytest.raises(ValueError):
        _stagel._try_stagel_send_slot(state)


def test_publication_failure_does_not_poison_replacement_authority(tmp_path: Path, monkeypatch):
    state, other = tmp_path / "state.json", tmp_path / "other.json"
    _stagel.provision_stagel_state(state)
    _stagel.provision_stagel_state(other)
    foreign = other.read_bytes()

    def fail(*args, **kwargs):
        os.replace(other, state)
        raise RuntimeError("replacement raced")

    monkeypatch.setattr(_stagel, "_stagel_atomic_write", fail)
    with pytest.raises(RuntimeError, match="replacement raced"):
        _stagel.record_stagel_response(state, "GET", 503, "/fixture")
    assert state.read_bytes() == foreign
    with pytest.raises(ValueError):
        _stagel._try_stagel_send_slot(state)


@pytest.mark.parametrize("complete_first", [False, True])
def test_sync_trace_refuses_repeated_header_start(tmp_path: Path, complete_first):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel.stagel_sync_trace(state, "one-request")
    try:
        boundary("http11.send_request_headers.started", _request())
        if complete_first:
            boundary("http11.send_request_headers.complete", {})
        with pytest.raises(_stagel.StageLStoppedError, match="binding-failure"):
            boundary("http11.send_request_headers.started", _request())
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert payload["stopped"] == {"reason_code": "binding-failure"}
    assert len(payload["sends"]) == 1
    assert len(payload.get("actual_sends", [])) == int(complete_first)


async def test_async_trace_refuses_repeated_header_start(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "one-request", "GET", "/fixture")
    try:
        await boundary.trace("http11.send_request_headers.started", _request())
        await boundary.trace("http11.send_request_headers.complete", {})
        with pytest.raises(_stagel.StageLStoppedError, match="binding-failure"):
            await boundary.trace("http11.send_request_headers.started", _request())
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert payload["stopped"] == {"reason_code": "binding-failure"}
    assert len(payload["sends"]) == len(payload["actual_sends"]) == 1


async def test_sdk_binding_preserves_response_identity_with_url_encoding(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    path = "/fixture/café"
    boundary = _stagel._StageLSendBoundary(state, "encoded", "GET", path)
    try:
        await boundary.trace(
            "http11.send_request_headers.started",
            {"request": httpx.Request("GET", "https://fixture.invalid" + path)},
        )
        await boundary.trace("http11.send_request_headers.complete", {})
        await boundary.trace(
            "http11.receive_response_headers.complete",
            {"return_value": (b"HTTP/1.1", 200, b"OK", [])},
        )
        assert (
            _stagel.record_stagel_response(state, "GET", 200, path, observation_id="encoded")
            is None
        )
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert len(payload["responses"]) == 1
    assert "stopped" not in payload


@pytest.mark.parametrize("mock_handoff", [False, True])
async def test_cancelled_queued_response_is_durable(tmp_path: Path, monkeypatch, mock_handoff):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "cancelled-response", "GET", "/fixture")
    if mock_handoff:
        await boundary.aenter()
    loop = asyncio.get_running_loop()
    occupied = ThreadPoolExecutor(max_workers=1)
    blocker_started, submitted = asyncio.Event(), asyncio.Event()
    release = threading.Event()
    original_submit = loop.run_in_executor

    def block():
        loop.call_soon_threadsafe(blocker_started.set)
        release.wait()

    blocker = original_submit(occupied, block)
    await blocker_started.wait()

    def submit(executor, function, *args):
        future = original_submit(occupied if executor is None else executor, function, *args)
        submitted.set()
        return future

    monkeypatch.setattr(loop, "run_in_executor", submit)
    task = asyncio.create_task(
        boundary.trace(
            "http11.receive_response_headers.complete",
            {"return_value": (b"HTTP/1.1", 429, b"limited", [])},
        )
    )
    try:
        await submitted.wait()
        task.cancel()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        await blocker
    finally:
        release.set()
        boundary.close()
        occupied.shutdown(wait=True)
    assert _stagel.read_stagel_stop(state, required=True) == {
        "method": "GET",
        "status": 429,
        "path": "<unmatched-route>",
    }
    with pytest.raises(_stagel.StageLStoppedError):
        _stagel._try_stagel_send_slot(state)


def _assert_ceiling_trace(timestamps):
    assert len(timestamps) == 160
    assert timestamps[80] == 1065.125
    for index, moment in enumerate(timestamps):
        assert sum(stamp > moment - 65 for stamp in timestamps[: index + 1]) <= 80


async def test_async_physical_window_waits_at_exact_ceiling(tmp_path: Path, monkeypatch):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    current = 1000.0
    waits = []
    timestamps = []

    async def sleep(delay):
        nonlocal current
        with _stagel._stagel_state(state, blocking=False) as authority:
            assert authority is not None
        waits.append(delay)
        current += delay

    monkeypatch.setattr(
        _stagel, "time", SimpleNamespace(monotonic=lambda: current, time=_stagel.time.time)
    )
    monkeypatch.setattr(sdk.asyncio, "sleep", sleep)
    for index in range(160):
        slot = 1000.0 + index * 0.8125
        assert _stagel._try_stagel_send_slot(state, now=slot) == 0
        current = slot + (0.125 if index < 80 else 0)
        boundary = _stagel._StageLSendBoundary(
            state, f"async-{index}", "GET", "/fixture", reserved=True
        )
        try:
            await boundary.aenter()
            timestamps.append(current)
            boundary.finish_send()
        finally:
            boundary.close()
    assert waits == [0.125] * 80
    _assert_ceiling_trace(timestamps)
    assert "stopped" not in json.loads(state.read_text())


def _paced_sync_process(state, connection, parent_connection, *, handoff_lag):
    parent_connection.close()
    current = 1000.0
    waits = []

    def sleep(delay):
        nonlocal current
        with _stagel._stagel_state(state, blocking=False) as authority:
            assert authority is not None
        waits.append(delay)
        current += delay

    wall_epoch = 1_800_000_000.0
    _stagel.time = SimpleNamespace(
        monotonic=lambda: current, time=lambda: wall_epoch + current, sleep=sleep
    )
    log = io.StringIO()
    handler = logging.StreamHandler(log)
    logger = logging.getLogger(sdk.__name__)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    with connection:
        for index in iter(connection.recv, None):
            slot = 1000.0 + index * 0.8125
            assert _stagel._try_stagel_send_slot(state, now=slot) == 0
            initial_lag = 0.125 if index < 80 else 0
            current = slot + (0 if handoff_lag else initial_lag)
            boundary = _stagel._StageLSendBoundary(
                state, f"process-{index}", "GET", "/fixture", reserved=True
            )
            waits.clear()
            try:
                boundary("http11.send_request_headers.started", _request())
                if handoff_lag:
                    current += initial_lag
                boundary("http11.send_request_headers.complete", {})
                connection.send((current, waits, log.getvalue()))
                log.seek(0)
                log.truncate()
            finally:
                boundary.close()


def _paced_sync_history(state, *, process_count, send_count, handoff_lag):
    _stagel.provision_stagel_state(state)
    context = multiprocessing.get_context("fork")
    workers = []
    history = []
    try:
        for _ in range(process_count):
            parent, child = context.Pipe()
            process = context.Process(
                target=_paced_sync_process,
                args=(state, child, parent),
                kwargs={"handoff_lag": handoff_lag},
            )
            process.start()
            child.close()
            workers.append((process, parent))
        for index in range(send_count):
            _, parent = workers[index % len(workers)]
            parent.send(index)
            history.append(parent.recv())
    finally:
        for _, parent in workers:
            with suppress(BrokenPipeError, ConnectionResetError):
                parent.send(None)
            parent.close()
        for process, _ in workers:
            process.join()

    assert all(process.exitcode == 0 for process, _ in workers)
    return history


def test_sync_physical_window_waits_at_exact_ceiling_across_processes(tmp_path: Path):
    state = tmp_path / "state.json"
    history = _paced_sync_history(state, process_count=3, send_count=160, handoff_lag=False)
    timestamps = []
    for index, (current, waits, _) in enumerate(history):
        assert waits == ([] if index < 80 else [0.125])
        timestamps.append(current)
    _assert_ceiling_trace(timestamps)
    assert "stopped" not in json.loads(state.read_text())


@pytest.mark.parametrize("latched", [False, True])
async def test_physical_window_refuses_after_bound_or_latch(tmp_path: Path, monkeypatch, latched):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    for index in range(80):
        _stagel.record_stagel_send(state, now=100.0, observation_id=f"initial-{index}")
    current = 100.0
    waits = []

    async def sleep(delay):
        nonlocal current
        waits.append(delay)
        current += delay
        if latched:
            _stagel.trip_stagel_event(state, "cleanup-failure")
        else:
            # Another process can take the newly opened budget while we sleep.
            for index in range(80):
                _stagel.record_stagel_send(state, now=current, observation_id=f"other-{index}")

    monkeypatch.setattr(
        _stagel, "time", SimpleNamespace(monotonic=lambda: current, time=_stagel.time.time)
    )
    monkeypatch.setattr(sdk.asyncio, "sleep", sleep)
    boundary = _stagel._StageLSendBoundary(state, "contender", "GET", "/fixture", reserved=True)
    error = _stagel.StageLStoppedError if latched else RuntimeError
    message = "cleanup-failure" if latched else "physical send budget unavailable"
    try:
        with pytest.raises(error, match=message):
            await boundary.aenter()
    finally:
        boundary.close()
    assert waits == [65.0]
    assert not boundary.seen_send
    with _stagel._stagel_state(state, blocking=False) as authority:
        assert authority is not None
        assert ("stopped" in authority) == latched


def test_failed_handoff_stops_without_inventing_physical_send(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel.stagel_sync_trace(state, "failed-handoff")
    try:
        boundary("http11.send_request_headers.started", _request())
        assert "actual_sends" not in json.loads(state.read_text())
        with pytest.raises(_stagel.StageLStoppedError, match="binding-failure"):
            boundary("http11.send_request_headers.failed", {"exception": OSError("failed")})
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert payload["stopped"] == {"reason_code": "binding-failure"}
    assert "actual_sends" not in payload


async def test_slow_body_fallback_does_not_recount_evicted_response(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "slow-body", "GET", "/fixture")
    await _stagel._stagel_durable_call(
        boundary.observe_trace_response,
        {
            "return_value": (b"HTTP/1.1", 200, b"OK", []),
        },
        now=100.0,
    )
    for index in range(89):
        assert (
            _stagel.record_stagel_response(
                state, "GET", 200, "/other", now=300.0, observation_id=f"other-{index}"
            )
            is None
        )
    assert len(json.loads(state.read_text())["responses"]) == 89
    await _stagel._stagel_durable_call(boundary.record_response, 200, now=301.0)
    payload = json.loads(state.read_text())
    assert len(payload["responses"]) == 89
    assert "stopped" not in payload


async def test_mock_response_fallback_records_once_without_header_trace(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "mock-body", "GET", "/fixture")
    await _stagel._stagel_durable_call(boundary.record_response, 200, now=100.0)
    await _stagel._stagel_durable_call(boundary.record_response, 200, now=300.0)
    assert len(json.loads(state.read_text())["responses"]) == 1


@pytest.mark.parametrize("response_event", [False, True])
async def test_owner_release_never_queues_behind_blocked_entrant(
    tmp_path: Path, monkeypatch, response_event
):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    owner = _stagel._StageLSendBoundary(state, "owner", "GET", "/fixture")
    contender = _stagel._StageLSendBoundary(state, "contender", "GET", "/fixture")
    await owner.aenter()
    loop = asyncio.get_running_loop()
    occupied = ThreadPoolExecutor(max_workers=1)
    worker_started, checkpoint = asyncio.Event(), asyncio.Event()
    original_submit, original_enter = loop.run_in_executor, contender.enter

    def enter():
        loop.call_soon_threadsafe(worker_started.set)
        original_enter()

    def submit(executor, function, *args):
        return original_submit(occupied if executor is None else executor, function, *args)

    monkeypatch.setattr(contender, "enter", enter)
    monkeypatch.setattr(loop, "run_in_executor", submit)

    async def compete():
        try:
            await contender.aenter()
        finally:
            contender.close()

    competing = asyncio.create_task(compete())
    await worker_started.wait()
    event = (
        "http11.receive_response_headers.complete"
        if response_event
        else "http11.send_request_headers.complete"
    )
    info = {"return_value": (b"HTTP/1.1", 200, b"OK", [])} if response_event else {}
    completion = asyncio.create_task(owner.trace(event, info))
    loop.call_soon(checkpoint.set)
    try:
        await checkpoint.wait()
        assert owner._state is None  # release cannot sit behind the blocked entrant
        await completion
        await competing
    finally:
        owner.close()
        contender.close()
        await asyncio.gather(completion, competing, return_exceptions=True)
        occupied.shutdown(wait=True)


def _attempt_fenced_send(state_path, connection):
    boundary = _stagel.stagel_sync_trace(state_path, "other-process")
    try:
        boundary("http11.send_request_headers.started", _request())
    except Exception as error:
        connection.send(("refused", str(error)))
    else:
        connection.send(("physical-send", ""))
    finally:
        boundary.close()
        connection.close()


@pytest.mark.parametrize("status", [200, 429])
async def test_queued_physical_response_fences_other_process(tmp_path: Path, monkeypatch, status):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    if status == 200:
        for index in range(89):
            _stagel.record_stagel_response(
                state, "GET", 200, "/earlier", observation_id=f"r-{index}"
            )
    boundary = _stagel._StageLSendBoundary(state, "queued-answer", "GET", "/fixture")
    loop = asyncio.get_running_loop()
    occupied = ThreadPoolExecutor(max_workers=1)
    started, submitted = asyncio.Event(), asyncio.Event()
    release = threading.Event()
    original_submit = loop.run_in_executor

    def block():
        loop.call_soon_threadsafe(started.set)
        release.wait()

    blocker = original_submit(occupied, block)
    await started.wait()

    def submit(executor, function, *args):
        future = original_submit(occupied if executor is None else executor, function, *args)
        submitted.set()
        return future

    monkeypatch.setattr(loop, "run_in_executor", submit)
    response = asyncio.create_task(
        boundary.trace(
            "http11.receive_response_headers.complete",
            {"return_value": (b"HTTP/1.1", status, b"fixture", [])},
        )
    )
    try:
        await submitted.wait()
        context = multiprocessing.get_context("spawn")
        reader, writer = context.Pipe(duplex=False)
        process = context.Process(target=_attempt_fenced_send, args=(str(state), writer))
        process.start()
        writer.close()
        outcome, reason = reader.recv()
        reader.close()
        process.join()
        assert process.exitcode == 0
        assert outcome == "refused"
        assert "pending" in reason
    finally:
        release.set()
        await blocker
        await response
        occupied.shutdown(wait=True)
    stop = _stagel.read_stagel_stop(state, required=True)
    assert stop == (
        {"reason_code": "response-window"}
        if status == 200
        else {"method": "GET", "status": 429, "path": "<unmatched-route>"}
    )


def test_response_fence_uses_original_run_identity(tmp_path: Path):
    state, other = tmp_path / "state.json", tmp_path / "other.json"
    _stagel.provision_stagel_state(state)
    _stagel.provision_stagel_state(other)
    boundary = _stagel.stagel_sync_trace(state, "old-run")
    foreign = other.read_bytes()
    os.replace(other, state)
    os.replace(str(other) + ".lock", str(state) + ".lock")
    with pytest.raises(_stagel.StageLIdentityError):
        _stagel._stagel_response_fence(state, boundary.run_id)
    assert state.read_bytes() == foreign


def test_pending_receipt_truncation_is_not_silent_within_generation(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "lost-receipt", "GET", "/fixture")
    authority = Path(str(state) + ".lock")
    original = authority.read_bytes()
    _stagel._stagel_response_fence(state, boundary.run_id, lock_identity=boundary.lock_identity)
    authority.write_bytes(original)
    with pytest.raises(_stagel.StageLProgressError, match="history rollback"):
        boundary.enter()
    boundary.close()


def test_missing_authority_with_pending_receipt_cannot_admit(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "pending-deleted", "GET", "/fixture")
    _stagel._stagel_response_fence(state, boundary.run_id, lock_identity=boundary.lock_identity)
    Path(str(state) + ".lock").unlink()
    try:
        with pytest.raises(FileNotFoundError):
            boundary.enter()
    finally:
        boundary.close()


def test_settlement_without_pending_receipt_fails_closed(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "no-receipt", "GET", "/fixture")
    fence = (*boundary.lock_identity, boundary.run_id, "0" * 32)
    with pytest.raises(_stagel.StageLIdentityError, match="lost or already settled"):
        _stagel._stagel_settle_response_fence(state, fence)


def test_progress_witness_survives_more_than_16k_of_pending_receipts(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "many", "GET", "/fixture")
    for _ in range(150):
        _stagel._stagel_response_fence(state, boundary.run_id, lock_identity=boundary.lock_identity)
    authority = Path(str(state) + ".lock")
    assert authority.stat().st_size > 16384
    evidence = _stagel.stagel_authority_evidence(state)
    assert evidence["generation"] == 0
    assert _stagel._try_stagel_send_slot(state) > 0


def test_live_boundary_refuses_same_run_authority_inode_replacement(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "old-inode", "GET", "/fixture")
    authority = Path(str(state) + ".lock")
    replacement = tmp_path / "new-lock"
    replacement.write_bytes(authority.read_bytes())
    replacement.chmod(0o600)
    os.replace(replacement, authority)
    try:
        with pytest.raises(_stagel.StageLIdentityError, match="lock inode changed"):
            boundary.enter()
    finally:
        boundary.close()
    assert not boundary.seen_send


def test_live_participant_refuses_clone_before_next_boundary(tmp_path: Path):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    first = _stagel._StageLSendBoundary(state, "first", "GET", "/fixture")
    first.enter()
    first.finish_send()
    authority = Path(str(state) + ".lock")
    replacement = tmp_path / "same-run-clone"
    replacement.write_bytes(authority.read_bytes())
    replacement.chmod(0o600)
    os.replace(replacement, authority)
    with pytest.raises(_stagel.StageLIdentityError, match="live participant"):
        _stagel._StageLSendBoundary(state, "next", "GET", "/fixture")
    with pytest.raises(_stagel.StageLIdentityError, match="live participant"):
        _stagel._try_stagel_send_slot(state)


def _fresh_process_admission(state_path, connection):
    try:
        _stagel._try_stagel_send_slot(state_path)
    except Exception as error:
        connection.send(("refused", type(error).__name__))
    else:
        connection.send(("admitted", ""))
    finally:
        connection.close()


@pytest.mark.parametrize("violation", ["replay-generation", "clear-stop", "replace-stop"])
def test_fresh_process_refuses_appended_progress_replay(tmp_path: Path, violation):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    original = json.loads(state.read_text())
    authority = Path(str(state) + ".lock")
    first_witness = json.loads(authority.read_text().splitlines()[1])
    _stagel.trip_stagel_event(state, "residue")
    if violation == "replay-generation":
        replay = first_witness
    else:
        original["generation"] = 2
        if violation == "replace-stop":
            original["stopped"] = {"reason_code": "cleanup-failure"}
        replay = {
            "generation": 2,
            "digest": _stagel._stagel_digest(original),
            "stopped": original.get("stopped"),
        }
    state.write_text(json.dumps(original))
    with authority.open("ab") as stream:
        stream.write((json.dumps(replay) + "\n").encode("ascii"))
    context = multiprocessing.get_context("spawn")
    reader, writer = context.Pipe(duplex=False)
    process = context.Process(target=_fresh_process_admission, args=(str(state), writer))
    process.start()
    writer.close()
    try:
        assert reader.recv() == ("refused", "StageLProgressError")
    finally:
        reader.close()
        process.join()
    assert process.exitcode == 0


# --- Stage L journal: one validated replay, then incremental tail reads -------------------


class _JournalSpy:
    """Record, per _stagel_authority_records call, the journal bytes read and records decoded."""

    def __init__(self, monkeypatch):
        self.calls: list[dict] = []
        self._active: dict | None = None
        records, pread, apply = (
            _stagel._stagel_authority_records,
            os.pread,
            _stagel._StageLJournal.apply,
        )

        def traced_records(lock_fd, journal_fd, root, **kwargs):
            size = kwargs.get("legacy_size")
            call = {
                "root": root,
                "size": os.fstat(journal_fd).st_size if size is None else size,
                "reads": [],
                "applied": 0,
            }
            self.calls.append(call)
            self._active = call
            try:
                return records(lock_fd, journal_fd, root, **kwargs)
            finally:
                self._active = None

        def traced_pread(fd, length, offset):
            # The lock identity and anchor reads are not journal reads.
            caller = sys._getframe(1).f_code.co_name
            if self._active is not None and caller == "_stagel_authority_records":
                self._active["reads"].append((offset, length))
            return pread(fd, length, offset)

        def traced_apply(journal, record, run_id):
            if self._active is not None:
                self._active["applied"] += 1
            return apply(journal, record, run_id)

        monkeypatch.setattr(_stagel, "_stagel_authority_records", traced_records)
        monkeypatch.setattr(os, "pread", traced_pread)
        monkeypatch.setattr(_stagel._StageLJournal, "apply", traced_apply)

    def reads(self):
        return [call["reads"] for call in self.calls]


@pytest.fixture
def journal_cache(monkeypatch):
    """A private snapshot cache: each test starts cold and sees only its own authority."""
    cache: dict = {}
    monkeypatch.setattr(_stagel, "_STAGEL_JOURNAL_SEEN", cache)
    return cache


def _only_entry():
    (entry,) = _stagel._STAGEL_JOURNAL_SEEN.values()
    return entry


def _journal_pairs(state, boundary, count):
    """Append count response receipts and their settlements: 2 * count journal records."""
    for _ in range(count):
        fence = _stagel._stagel_response_fence(
            state, boundary.run_id, lock_identity=boundary.lock_identity
        )
        _stagel._stagel_settle_response_fence(state, fence)


def _read_journal(state):
    fd, _ = _stagel._stagel_private_file(os.fspath(state) + ".lock", create=False)
    try:
        with _stagel._stagel_journal(state, fd) as files:
            return _stagel._stagel_authority_records(fd, *files)
    finally:
        os.close(fd)


def _journal_state(journal):
    return (
        journal.witness,
        journal.receipts,
        journal.pending,
        journal.unresolved,
        journal.versions,
    )


def _tamper_in_place(path: Path) -> None:
    """Rewrite one hex digit of the first witness digest: same length, same inode."""
    marker = b'"digest":"'
    at = path.read_bytes().index(marker, 65) + len(marker)
    with path.open("r+b") as stream:
        stream.seek(at)
        digit = stream.read(1)
        stream.seek(at)
        stream.write(b"1" if digit == b"0" else b"0")


def _touch(path: Path) -> None:
    info = path.stat()
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))


def _seeded_authority(tmp_path: Path, monkeypatch, *, rotated: bool):
    """A provisioned authority with a multi-record journal whose snapshot is already cached."""
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "seed", "GET", "/fixture")
    _journal_pairs(state, boundary, 12)
    journal = Path(str(state) + ".lock")
    if rotated:
        with monkeypatch.context() as patch:
            patch.setattr(_stagel, "_STAGEL_JOURNAL_COMPACT_AT", journal.stat().st_size - 1)
            _stagel.stagel_authority_evidence(state)
        journal = Path(str(state) + ".journal")
        assert journal.exists()
        _journal_pairs(state, boundary, 2)
    _stagel.stagel_authority_evidence(state)
    assert _only_entry().offset == journal.stat().st_size
    return state, boundary, journal


def test_admission_sequence_replays_the_journal_once_then_reads_only_tails(
    tmp_path: Path, monkeypatch, journal_cache
):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    setup = _stagel._StageLSendBoundary(state, "setup", "GET", "/fixture")
    _journal_pairs(state, setup, 4)
    authority = Path(str(state) + ".lock")
    seeded = authority.read_bytes()
    journal_cache.clear()  # a fresh process: nothing validated yet
    spy = _JournalSpy(monkeypatch)

    _stagel.raise_if_stagel_stopped(state, required=True)  # preflight
    boundary = _stagel._StageLSendBoundary(state, "admission", "GET", "/fixture")
    try:
        boundary("http11.send_request_headers.started", _request())  # admission
        boundary("http11.send_request_headers.complete", {})  # handoff
        boundary(  # response fence, then settlement
            "http11.receive_response_headers.complete",
            {"return_value": (b"HTTP/1.1", 200, b"OK", [])},
        )
    finally:
        boundary.close()
    _stagel.raise_if_stagel_stopped(state, required=True)

    final = authority.read_bytes()
    first, *later = spy.calls
    assert len(spy.calls) >= 10
    assert first["reads"] == [(0, len(seeded))]
    assert first["applied"] == seeded.count(b"\n") - 1 > 8
    covered = first["size"]
    for call in later:
        grown = call["size"] - covered
        assert call["reads"] == ([(covered, grown)] if grown else []), call
        assert call["applied"] == final[covered : call["size"]].count(b"\n")
        covered = call["size"]
    assert covered == len(final)
    assert any(call["reads"] == [] for call in later)
    assert any(call["reads"] and call["applied"] for call in later)
    # Every journal record was decoded exactly once, and only one read started at offset 0.
    assert sum(call["applied"] for call in spy.calls) == final.count(b"\n") - 1
    assert sum(offset == 0 for call in spy.calls for offset, _ in call["reads"]) == 1
    payload = json.loads(state.read_text())
    assert len(payload["responses"]) == len(payload["actual_sends"]) == 1
    assert "stopped" not in payload


def test_compaction_rotates_the_root_with_one_full_read_then_reads_only_tails(
    tmp_path: Path, monkeypatch, journal_cache
):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    boundary = _stagel._StageLSendBoundary(state, "rotation", "GET", "/fixture")
    _journal_pairs(state, boundary, 12)
    held = _stagel._stagel_response_fence(
        state, boundary.run_id, lock_identity=boundary.lock_identity
    )
    authority, journal = Path(str(state) + ".lock"), Path(str(state) + ".journal")
    legacy_size = authority.stat().st_size
    spy = _JournalSpy(monkeypatch)

    with monkeypatch.context() as patch:
        patch.setattr(_stagel, "_STAGEL_JOURNAL_COMPACT_AT", legacy_size - 1)
        _stagel.stagel_authority_evidence(state)
    rotated_size = journal.stat().st_size
    assert 0 < rotated_size < legacy_size
    # The old root was warm, so compacting it needed no full read.
    assert spy.calls
    assert all(call["root"] == _stagel._STAGEL_LEGACY_JOURNAL for call in spy.calls)
    assert all(offset != 0 for call in spy.calls for offset, _ in call["reads"])

    start = len(spy.calls)
    _stagel.stagel_authority_evidence(state)
    first = spy.calls[start]
    assert first["root"] != _stagel._STAGEL_LEGACY_JOURNAL
    assert first["reads"] == [(0, rotated_size)]
    assert first["applied"] == 0  # the checkpoint line is loaded, not replayed record by record
    assert _only_entry().offset == rotated_size

    # The receipt held across the rotation lives on in the checkpoint; more records follow it.
    _stagel._stagel_settle_response_fence(state, held)
    _journal_pairs(state, boundary, 3)
    _stagel.stagel_authority_evidence(state)
    final = journal.read_bytes()
    covered = rotated_size
    for call in spy.calls[start + 1 :]:
        grown = call["size"] - covered
        assert call["reads"] == ([(covered, grown)] if grown else []), call
        assert call["applied"] == final[covered : call["size"]].count(b"\n")
        covered = call["size"]
    assert covered == len(final)
    assert sum(offset == 0 for call in spy.calls[start:] for offset, _ in call["reads"]) == 1
    assert not _stagel._stagel_pending_response(state, boundary.run_id)


def test_rotated_checkpoint_commitment_is_checked_by_the_first_full_read(
    tmp_path: Path, monkeypatch, journal_cache
):
    state, _, journal = _seeded_authority(tmp_path, monkeypatch, rotated=True)
    _tamper_in_place(journal)
    journal_cache.clear()  # a fresh process has no snapshot to trust
    with pytest.raises(_stagel.StageLProgressError, match="witness invalid"):
        _stagel.stagel_authority_evidence(state)
    assert not journal_cache


@pytest.mark.parametrize("rotated", [False, True], ids=["legacy-journal", "checkpointed-journal"])
@pytest.mark.parametrize("damage", ["truncate", "overwrite", "overwrite-then-torn-append"])
def test_journal_rollback_is_still_refused(
    tmp_path: Path, monkeypatch, journal_cache, rotated, damage
):
    state, _, journal = _seeded_authority(tmp_path, monkeypatch, rotated=rotated)
    size = journal.stat().st_size
    spy = _JournalSpy(monkeypatch)
    expected = []
    if damage == "truncate":
        os.truncate(journal, size - 1)  # refused from the size alone: nothing is read
    else:
        _tamper_in_place(journal)
        if damage == "overwrite":
            _touch(journal)  # same length, new stat: the prefix hash decides
            expected = [(0, size)]
        else:
            torn = b'{"generation":'
            with journal.open("ab") as stream:
                stream.write(torn)
            expected = [(size, len(torn)), (0, size)]  # the bad tail sends it to the prefix hash
    with pytest.raises(_stagel.StageLProgressError, match="history rollback"):
        _stagel.stagel_authority_evidence(state)
    assert spy.reads() == [expected]


@pytest.mark.parametrize("rotated", [False, True], ids=["legacy-journal", "checkpointed-journal"])
def test_touched_but_intact_journal_is_reverified_once(
    tmp_path: Path, monkeypatch, journal_cache, rotated
):
    state, _, journal = _seeded_authority(tmp_path, monkeypatch, rotated=rotated)
    size = journal.stat().st_size
    expected = _journal_state(_read_journal(state))
    spy = _JournalSpy(monkeypatch)
    _touch(journal)
    assert _journal_state(_read_journal(state)) == expected
    assert _journal_state(_read_journal(state)) == expected
    assert spy.reads() == [[(0, size)], []]
    info = journal.stat()
    assert _only_entry().stat == (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)


_BAD_TAILS = {
    "torn": lambda run_id: b'{"generation":1,"digest":"',
    "oversized": lambda run_id: (
        b'{"pad":"' + b"a" * (_stagel._STAGEL_JOURNAL_RECORD_MAX + 1) + b'"}\n'
    ),
    "generation-replay": lambda run_id: (
        b'{"generation":0,"digest":"' + b"a" * 64 + b'","stopped":null}\n'
    ),
    "generation-gap": lambda run_id: (
        b'{"generation":2,"digest":"' + b"a" * 64 + b'","stopped":null}\n'
    ),
    "chronology": lambda run_id: (
        json.dumps({"response": "settled", "id": "0" * 32, "run_id": run_id}).encode() + b"\n"
    ),
}


@pytest.mark.parametrize("rotated", [False, True], ids=["legacy-journal", "checkpointed-journal"])
@pytest.mark.parametrize("bad_tail", sorted(_BAD_TAILS))
def test_invalid_tail_fails_closed_and_leaves_the_snapshot_intact(
    tmp_path: Path, monkeypatch, journal_cache, rotated, bad_tail
):
    state, boundary, journal = _seeded_authority(tmp_path, monkeypatch, rotated=rotated)
    tail = _BAD_TAILS[bad_tail](boundary.run_id)
    before = _only_entry()
    expected = _journal_state(_read_journal(state))
    original = journal.read_bytes()
    spy = _JournalSpy(monkeypatch)

    with journal.open("ab") as stream:
        stream.write(tail)
    with pytest.raises(_stagel.StageLProgressError, match="witness invalid"):
        _stagel.stagel_authority_evidence(state)
    assert _only_entry() is before
    # Only the tail was read, then the cached prefix was re-verified: it was intact.
    assert spy.reads() == [[(len(original), len(tail)), (0, len(original))]]

    os.truncate(journal, len(original))
    # Append then truncate can leave mtime and ctime unchanged (coarse kernel clock): force a
    # new stat so the restored prefix is always re-verified.
    _touch(journal)
    assert _journal_state(_read_journal(state)) == expected
    assert spy.calls[-1]["reads"] == [(0, len(original))]
    _journal_pairs(state, boundary, 1)  # the authority keeps working
    assert not _stagel._stagel_pending_response(state, boundary.run_id)


@pytest.mark.parametrize("cold", [False, True], ids=["warm-cache", "cold-cache"])
def test_oversized_journal_is_refused_before_any_read(
    tmp_path: Path, monkeypatch, journal_cache, cold
):
    state, _, journal = _seeded_authority(tmp_path, monkeypatch, rotated=False)
    if cold:
        journal_cache.clear()
    monkeypatch.setattr(_stagel, "_STAGEL_JOURNAL_MAX", journal.stat().st_size - 1)
    spy = _JournalSpy(monkeypatch)
    with pytest.raises(_stagel.StageLProgressError, match="oversized"):
        _stagel.stagel_authority_evidence(state)
    assert spy.reads() == [[]]


def test_legacy_size_recovery_rereads_the_whole_file_and_keeps_the_rollback_check(
    tmp_path: Path, monkeypatch, journal_cache
):
    state, _, journal = _seeded_authority(tmp_path, monkeypatch, rotated=False)
    size = journal.stat().st_size
    fd, _ = _stagel._stagel_private_file(os.fspath(journal), create=False)
    try:
        spy = _JournalSpy(monkeypatch)
        recovered = _stagel._stagel_authority_records(
            fd, fd, _stagel._STAGEL_LEGACY_JOURNAL, legacy_size=size
        )
        assert spy.reads() == [[(0, size)]]
        assert spy.calls[0]["applied"] == journal.read_bytes().count(b"\n") - 1
        assert _journal_state(recovered) == _journal_state(_read_journal(state))
        with pytest.raises(_stagel.StageLProgressError, match="history rollback"):
            _stagel._stagel_authority_records(
                fd, fd, _stagel._STAGEL_LEGACY_JOURNAL, legacy_size=size - 1
            )
        assert spy.calls[-1]["reads"] == [(0, size - 1)]
    finally:
        os.close(fd)


def test_journal_copy_shares_no_container_with_the_original():
    journal = _stagel._StageLJournal(
        witness={"generation": 3, "digest": "a" * 64, "stopped": {"reason_code": "residue"}},
        receipts={"b" * 32: "pending"},
        pending={("c" * 32, "d" * 32)},
        unresolved={"e" * 32},
        versions={"f" * 32: 2},
    )
    pristine = copy.deepcopy(journal)
    clone = journal.copy()
    assert clone == journal
    clone.witness["generation"] = 9
    clone.witness["stopped"]["reason_code"] = "cleanup-failure"
    for container in (clone.receipts, clone.pending, clone.unresolved, clone.versions):
        container.clear()
    assert journal == pristine
    assert _stagel._StageLJournal().copy() == _stagel._StageLJournal()


def test_callers_cannot_alias_or_corrupt_the_cached_snapshot(tmp_path: Path, journal_cache):
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    settled, unresolved, pending = ("a" * 32, "b" * 32, "c" * 32)
    with _stagel._stagel_state(state) as authority:
        for event in (
            (settled, "1" * 32, "started"),
            (settled, "1" * 32, "settled"),
            (unresolved, "2" * 32, "started"),
            (unresolved, "2" * 32, "unresolved"),
            (pending, "3" * 32, "started"),
        ):
            _stagel._stagel_publish_event(state, authority, mutation=event)
    _stagel.trip_stagel_event(state, "residue")
    boundary = _stagel._StageLSendBoundary(state, "alias", "GET", "/fixture")
    _stagel._stagel_response_fence(state, boundary.run_id, lock_identity=boundary.lock_identity)

    first = _read_journal(state)
    expected = copy.deepcopy(_journal_state(first))
    assert all(expected)  # every container carries evidence, so a shared one would show
    first.witness["generation"] += 10
    first.witness["stopped"]["reason_code"] = "tampered"
    first.witness.pop("digest")
    for container in _journal_state(first)[1:]:
        container.clear()

    second = _read_journal(state)
    assert _journal_state(second) == expected
    cached = _only_entry().journal
    assert second is not first and second is not cached
    for mine, theirs in zip(_journal_state(second), _journal_state(cached), strict=True):
        assert mine is not theirs
    assert second.witness["stopped"] is not cached.witness["stopped"]

    fd, _ = _stagel._stagel_private_file(os.fspath(state) + ".lock", create=False)
    try:
        witness = _stagel._stagel_witness(state, fd)
        assert witness == expected[0]
        witness["generation"] = 10**6
        witness["stopped"].clear()
        assert _stagel._stagel_witness(state, fd) == expected[0]
    finally:
        os.close(fd)


# ---- Folded from tests/test_r073_physical_send_count.py: Request accounting follows physical
#   handoff, not admission.
@pytest.fixture
def clean_pacing():
    pacing.reset_registry()
    yield
    pacing.reset_registry()


def make_client(monkeypatch, handler):
    client = UniFiClient(Settings(api_key="test-key"))

    def new_client(self, key):
        return httpx.AsyncClient(
            base_url="https://fixture.invalid", transport=httpx.MockTransport(handler)
        )

    monkeypatch.setattr(UniFiClient, "_new_http_client", new_client)
    return client


@pytest.mark.usefixtures("clean_pacing")
@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.PoolTimeout])
async def test_pre_send_failure_is_not_counted(monkeypatch, error):
    def handler(request):
        raise error("no connection", request=request)

    client = make_client(monkeypatch, handler)
    try:
        with policy.upstream_call_scope() as count:
            with pytest.raises(UniFiConnectionError) as exc:
                await client.get("/v1/hosts")
            assert exc.value.request_sent is False
            assert count[0] == 0
    finally:
        await client.close()


@pytest.mark.usefixtures("clean_pacing")
async def test_after_handoff_failure_is_counted_once(monkeypatch):
    physical = []

    def handler(request):
        physical.append(request.url.path)
        raise httpx.ReadError("response lost", request=request)

    client = make_client(monkeypatch, handler)
    try:
        with policy.upstream_call_scope() as count:
            with pytest.raises(UniFiConnectionError) as exc:
                await client.get("/v1/hosts")
            assert exc.value.request_sent is True
            assert count[0] == len(physical) == 1
    finally:
        await client.close()


@pytest.mark.usefixtures("clean_pacing")
async def test_retry_counts_every_send_once(monkeypatch):
    physical = []

    def handler(request):
        physical.append(request.url.path)
        if len(physical) == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json={"data": []})

    client = make_client(monkeypatch, handler)
    try:
        with policy.upstream_call_scope() as count:
            await client.get("/v1/hosts")
            assert count[0] == len(physical) == 2
    finally:
        await client.close()


@pytest.mark.usefixtures("clean_pacing")
async def test_guard_refusal_before_send_is_not_counted(monkeypatch):
    physical = []
    client = make_client(monkeypatch, lambda req: physical.append(req) or httpx.Response(200))
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", "fixture")

    async def refuse(_path, **_kwargs):
        raise ValueError("guard refused")

    monkeypatch.setattr("tools.harness._stagel.acquire_stagel_send_slot", refuse)
    try:
        with policy.upstream_call_scope() as count:
            with pytest.raises(ValueError, match="guard refused"):
                await client.get("/v1/hosts")
            assert count[0] == len(physical) == 0
    finally:
        await client.close()


@pytest.mark.usefixtures("clean_pacing")
async def test_cancellation_before_send_is_not_counted(monkeypatch):
    physical = []
    client = make_client(monkeypatch, lambda req: physical.append(req) or httpx.Response(200))

    async def cancelled(_path, **_kwargs):
        raise asyncio.CancelledError

    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", "fixture")
    monkeypatch.setattr("tools.harness._stagel.acquire_stagel_send_slot", cancelled)
    try:
        with policy.upstream_call_scope() as count:
            with pytest.raises(asyncio.CancelledError):
                await client.get("/v1/hosts")
            assert count[0] == len(physical) == 0
    finally:
        await client.close()


@pytest.mark.usefixtures("clean_pacing")
async def test_trace_then_response_is_not_double_counted(monkeypatch):
    physical = []

    async def handler(request):
        physical.append(request.url.path)
        await request.extensions["trace"]("http11.send_request_headers.complete", {})
        return httpx.Response(200, json={"data": []})

    client = make_client(monkeypatch, handler)
    try:
        with policy.upstream_call_scope() as count:
            await client.get("/v1/hosts")
            assert count[0] == len(physical) == 1
    finally:
        await client.close()


@pytest.mark.usefixtures("clean_pacing")
async def test_cancellation_after_handoff_is_counted(monkeypatch):
    physical = []

    async def handler(request):
        physical.append(request.url.path)
        await request.extensions["trace"]("http11.send_request_headers.complete", {})
        raise asyncio.CancelledError

    client = make_client(monkeypatch, handler)
    try:
        with policy.upstream_call_scope() as count:
            with pytest.raises(asyncio.CancelledError):
                await client.get("/v1/hosts")
            assert count[0] == len(physical) == 1
    finally:
        await client.close()


@pytest.mark.usefixtures("clean_pacing")
async def test_latched_real_stagel_guard_refuses_before_send(monkeypatch, tmp_path):
    from tools.harness._stagel import StageLStoppedError, provision_stagel_state, trip_stagel_event

    state = tmp_path / "authority.json"
    provision_stagel_state(state)
    trip_stagel_event(state, "binding-failure")
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    physical = []
    client = make_client(monkeypatch, lambda req: physical.append(req) or httpx.Response(200))
    try:
        with policy.upstream_call_scope() as count:
            with pytest.raises(StageLStoppedError):
                await client.get("/v1/hosts")
            assert count[0] == len(physical) == 0
    finally:
        await client.close()
