"""Deterministic coverage of the Stage L physical handoff and failure paths."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import multiprocessing
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

import unifi_fabric.client as sdk
from unifi_fabric.config import Settings


def _request():
    return {"request": httpx.Request("GET", "https://fixture.invalid/fixture")}


def test_sync_trace_reserves_budget_and_refuses_send_81(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    for index in range(80):
        boundary = sdk.stagel_sync_trace(state, f"sync-{index}")
        try:
            boundary("http11.send_request_headers.started", _request())
            boundary("http11.send_request_headers.complete", {})
        finally:
            boundary.close()
    boundary = sdk.stagel_sync_trace(state, "sync-81")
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
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "physical", "GET", "/fixture")
    try:
        await boundary.trace("http11.send_request_headers.started", _request())
        assert sdk._try_stagel_send_slot(state) > 0
        with pytest.raises(RuntimeError, match="async event API"):
            sdk.trip_stagel_event(state, "cleanup-failure")
        await boundary.trace("http11.send_request_headers.complete", {})
        await boundary.trace(
            "http11.receive_response_headers.complete",
            {"return_value": (b"HTTP/1.1", 200, b"OK", [])},
        )
        sdk.record_stagel_response(state, "GET", 200, "/fixture", observation_id="physical")
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert len(payload["actual_sends"]) == len(payload["responses"]) == 1


async def test_cancelled_async_entry_closes_late_thread_owner(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "cancelled", "GET", "/fixture")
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
    with sdk._stagel_state(state):
        task = asyncio.create_task(boundary.aenter())
        await asyncio.to_thread(started.wait)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        boundary.close()
    await asyncio.to_thread(finished.wait)
    assert sdk._try_stagel_send_slot(state) == 0
    assert os.fspath(state) not in sdk._STAGEL_ACTIVE_BOUNDARIES


async def test_cancelled_header_write_finally_releases_boundary(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "write", "GET", "/fixture")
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
    assert sdk._try_stagel_send_slot(state) == 0


async def test_sdk_rejects_unknown_transport_before_handoff(tmp_path: Path, monkeypatch):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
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
    sdk.provision_stagel_state(state)
    for index in range(88):
        assert (
            sdk.record_stagel_response(
                state, "GET", 200, "/fixture", now=100.0, observation_id=f"old-{index}"
            )
            is None
        )
    for moment in (159.0, 200.0):
        assert (
            sdk.record_stagel_response(
                state, "GET", 200, "/fixture", now=moment, observation_id=f"later-{moment}"
            )
            is None
        )
    stop = sdk.record_stagel_response(
        state, "GET", 200, "/fixture", now=150.0, observation_id="delayed"
    )
    assert stop == {"reason_code": "response-window"}
    events = json.loads(state.read_text())["responses"]
    assert [event[0] for event in events] == sorted(event[0] for event in events)


def test_response_delayed_beyond_retained_certainty_fails_closed(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    sdk.record_stagel_response(state, "GET", 200, "/fixture", now=200, observation_id="latest")
    stop = sdk.record_stagel_response(
        state, "GET", 200, "/fixture", now=139, observation_id="too-late"
    )
    assert stop == {"reason_code": "binding-failure"}


def test_runtime_publication_failure_poisoned_original(tmp_path: Path, monkeypatch):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)

    def fail(*args, **kwargs):
        raise RuntimeError("atomic replacement unavailable")

    monkeypatch.setattr(sdk, "_stagel_atomic_write", fail)
    with pytest.raises(RuntimeError, match="replacement unavailable"):
        sdk.record_stagel_response(state, "GET", 503, "/fixture")
    assert state.read_bytes() == b""
    with pytest.raises(ValueError):
        sdk._try_stagel_send_slot(state)


def test_publication_failure_does_not_poison_replacement_authority(tmp_path: Path, monkeypatch):
    state, other = tmp_path / "state.json", tmp_path / "other.json"
    sdk.provision_stagel_state(state)
    sdk.provision_stagel_state(other)
    foreign = other.read_bytes()

    def fail(*args, **kwargs):
        os.replace(other, state)
        raise RuntimeError("replacement raced")

    monkeypatch.setattr(sdk, "_stagel_atomic_write", fail)
    with pytest.raises(RuntimeError, match="replacement raced"):
        sdk.record_stagel_response(state, "GET", 503, "/fixture")
    assert state.read_bytes() == foreign
    with pytest.raises(ValueError):
        sdk._try_stagel_send_slot(state)


@pytest.mark.parametrize("complete_first", [False, True])
def test_sync_trace_refuses_repeated_header_start(tmp_path: Path, complete_first):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk.stagel_sync_trace(state, "one-request")
    try:
        boundary("http11.send_request_headers.started", _request())
        if complete_first:
            boundary("http11.send_request_headers.complete", {})
        with pytest.raises(sdk.StageLStoppedError, match="binding-failure"):
            boundary("http11.send_request_headers.started", _request())
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert payload["stopped"] == {"reason_code": "binding-failure"}
    assert len(payload["sends"]) == 1
    assert len(payload.get("actual_sends", [])) == int(complete_first)


async def test_async_trace_refuses_repeated_header_start(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "one-request", "GET", "/fixture")
    try:
        await boundary.trace("http11.send_request_headers.started", _request())
        await boundary.trace("http11.send_request_headers.complete", {})
        with pytest.raises(sdk.StageLStoppedError, match="binding-failure"):
            await boundary.trace("http11.send_request_headers.started", _request())
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert payload["stopped"] == {"reason_code": "binding-failure"}
    assert len(payload["sends"]) == len(payload["actual_sends"]) == 1


async def test_sdk_binding_preserves_response_identity_with_url_encoding(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    path = "/fixture/café"
    boundary = sdk._StageLSendBoundary(state, "encoded", "GET", path)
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
        assert sdk.record_stagel_response(state, "GET", 200, path, observation_id="encoded") is None
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert len(payload["responses"]) == 1
    assert "stopped" not in payload


@pytest.mark.parametrize("mock_handoff", [False, True])
async def test_cancelled_queued_response_is_durable(tmp_path: Path, monkeypatch, mock_handoff):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "cancelled-response", "GET", "/fixture")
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
    assert sdk.read_stagel_stop(state, required=True) == {
        "method": "GET",
        "status": 429,
        "path": "<unmatched-route>",
    }
    with pytest.raises(sdk.StageLStoppedError):
        sdk._try_stagel_send_slot(state)


def _assert_ceiling_trace(timestamps):
    assert len(timestamps) == 160
    assert timestamps[80] == 1060.125
    for index, moment in enumerate(timestamps):
        assert sum(stamp > moment - 60 for stamp in timestamps[: index + 1]) <= 80


async def test_async_physical_window_waits_at_exact_ceiling(tmp_path: Path, monkeypatch):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    current = 1000.0
    waits = []
    timestamps = []

    async def sleep(delay):
        nonlocal current
        with sdk._stagel_state(state, blocking=False) as authority:
            assert authority is not None
        waits.append(delay)
        current += delay

    monkeypatch.setattr(sdk, "time", SimpleNamespace(monotonic=lambda: current, time=sdk.time.time))
    monkeypatch.setattr(sdk.asyncio, "sleep", sleep)
    for index in range(160):
        slot = 1000.0 + index * 0.75
        assert sdk._try_stagel_send_slot(state, now=slot) == 0
        current = slot + (0.125 if index < 80 else 0)
        boundary = sdk._StageLSendBoundary(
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
        with sdk._stagel_state(state, blocking=False) as authority:
            assert authority is not None
        waits.append(delay)
        current += delay

    wall_epoch = 1_800_000_000.0
    sdk.time = SimpleNamespace(
        monotonic=lambda: current, time=lambda: wall_epoch + current, sleep=sleep
    )
    log = io.StringIO()
    handler = logging.StreamHandler(log)
    logger = logging.getLogger(sdk.__name__)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    with connection:
        for index in iter(connection.recv, None):
            slot = 1000.0 + index * 0.75
            assert sdk._try_stagel_send_slot(state, now=slot) == 0
            initial_lag = 0.125 if index < 80 else 0
            current = slot + (0 if handoff_lag else initial_lag)
            boundary = sdk._StageLSendBoundary(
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
    sdk.provision_stagel_state(state)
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
    sdk.provision_stagel_state(state)
    for index in range(80):
        sdk.record_stagel_send(state, now=100.0, observation_id=f"initial-{index}")
    current = 100.0
    waits = []

    async def sleep(delay):
        nonlocal current
        waits.append(delay)
        current += delay
        if latched:
            sdk.trip_stagel_event(state, "cleanup-failure")
        else:
            # Another process can take the newly opened budget while we sleep.
            for index in range(80):
                sdk.record_stagel_send(state, now=current, observation_id=f"other-{index}")

    monkeypatch.setattr(sdk, "time", SimpleNamespace(monotonic=lambda: current, time=sdk.time.time))
    monkeypatch.setattr(sdk.asyncio, "sleep", sleep)
    boundary = sdk._StageLSendBoundary(state, "contender", "GET", "/fixture", reserved=True)
    error = sdk.StageLStoppedError if latched else RuntimeError
    message = "cleanup-failure" if latched else "physical send budget unavailable"
    try:
        with pytest.raises(error, match=message):
            await boundary.aenter()
    finally:
        boundary.close()
    assert waits == [60.0]
    assert not boundary.seen_send
    with sdk._stagel_state(state, blocking=False) as authority:
        assert authority is not None
        assert ("stopped" in authority) == latched


def test_failed_handoff_stops_without_inventing_physical_send(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk.stagel_sync_trace(state, "failed-handoff")
    try:
        boundary("http11.send_request_headers.started", _request())
        assert "actual_sends" not in json.loads(state.read_text())
        with pytest.raises(sdk.StageLStoppedError, match="binding-failure"):
            boundary("http11.send_request_headers.failed", {"exception": OSError("failed")})
    finally:
        boundary.close()
    payload = json.loads(state.read_text())
    assert payload["stopped"] == {"reason_code": "binding-failure"}
    assert "actual_sends" not in payload


async def test_slow_body_fallback_does_not_recount_evicted_response(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "slow-body", "GET", "/fixture")
    await sdk._stagel_durable_call(
        boundary.observe_trace_response,
        {
            "return_value": (b"HTTP/1.1", 200, b"OK", []),
        },
        now=100.0,
    )
    for index in range(89):
        assert (
            sdk.record_stagel_response(
                state, "GET", 200, "/other", now=300.0, observation_id=f"other-{index}"
            )
            is None
        )
    assert len(json.loads(state.read_text())["responses"]) == 89
    await sdk._stagel_durable_call(boundary.record_response, 200, now=301.0)
    payload = json.loads(state.read_text())
    assert len(payload["responses"]) == 89
    assert "stopped" not in payload


async def test_mock_response_fallback_records_once_without_header_trace(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "mock-body", "GET", "/fixture")
    await sdk._stagel_durable_call(boundary.record_response, 200, now=100.0)
    await sdk._stagel_durable_call(boundary.record_response, 200, now=300.0)
    assert len(json.loads(state.read_text())["responses"]) == 1


@pytest.mark.parametrize("response_event", [False, True])
async def test_owner_release_never_queues_behind_blocked_entrant(
    tmp_path: Path, monkeypatch, response_event
):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    owner = sdk._StageLSendBoundary(state, "owner", "GET", "/fixture")
    contender = sdk._StageLSendBoundary(state, "contender", "GET", "/fixture")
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
    boundary = sdk.stagel_sync_trace(state_path, "other-process")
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
    sdk.provision_stagel_state(state)
    if status == 200:
        for index in range(89):
            sdk.record_stagel_response(state, "GET", 200, "/earlier", observation_id=f"r-{index}")
    boundary = sdk._StageLSendBoundary(state, "queued-answer", "GET", "/fixture")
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
    stop = sdk.read_stagel_stop(state, required=True)
    assert stop == (
        {"reason_code": "response-window"}
        if status == 200
        else {"method": "GET", "status": 429, "path": "<unmatched-route>"}
    )


def test_response_fence_uses_original_run_identity(tmp_path: Path):
    state, other = tmp_path / "state.json", tmp_path / "other.json"
    sdk.provision_stagel_state(state)
    sdk.provision_stagel_state(other)
    boundary = sdk.stagel_sync_trace(state, "old-run")
    foreign = other.read_bytes()
    os.replace(other, state)
    os.replace(str(other) + ".lock", str(state) + ".lock")
    with pytest.raises(sdk.StageLIdentityError):
        sdk._stagel_response_fence(state, boundary.run_id)
    assert state.read_bytes() == foreign


def test_pending_receipt_truncation_is_not_silent_within_generation(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "lost-receipt", "GET", "/fixture")
    authority = Path(str(state) + ".lock")
    original = authority.read_bytes()
    sdk._stagel_response_fence(state, boundary.run_id, lock_identity=boundary.lock_identity)
    authority.write_bytes(original)
    with pytest.raises(sdk.StageLProgressError, match="history rollback"):
        boundary.enter()
    boundary.close()


def test_missing_authority_with_pending_receipt_cannot_admit(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "pending-deleted", "GET", "/fixture")
    sdk._stagel_response_fence(state, boundary.run_id, lock_identity=boundary.lock_identity)
    Path(str(state) + ".lock").unlink()
    try:
        with pytest.raises(FileNotFoundError):
            boundary.enter()
    finally:
        boundary.close()


def test_settlement_without_pending_receipt_fails_closed(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "no-receipt", "GET", "/fixture")
    fence = (*boundary.lock_identity, boundary.run_id, "0" * 32)
    with pytest.raises(sdk.StageLIdentityError, match="lost or already settled"):
        sdk._stagel_settle_response_fence(state, fence)


def test_progress_witness_survives_more_than_16k_of_pending_receipts(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "many", "GET", "/fixture")
    for _ in range(150):
        sdk._stagel_response_fence(state, boundary.run_id, lock_identity=boundary.lock_identity)
    authority = Path(str(state) + ".lock")
    assert authority.stat().st_size > 16384
    evidence = sdk.stagel_authority_evidence(state)
    assert evidence["generation"] == 0
    assert sdk._try_stagel_send_slot(state) > 0


def test_live_boundary_refuses_same_run_authority_inode_replacement(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    boundary = sdk._StageLSendBoundary(state, "old-inode", "GET", "/fixture")
    authority = Path(str(state) + ".lock")
    replacement = tmp_path / "new-lock"
    replacement.write_bytes(authority.read_bytes())
    replacement.chmod(0o600)
    os.replace(replacement, authority)
    try:
        with pytest.raises(sdk.StageLIdentityError, match="lock inode changed"):
            boundary.enter()
    finally:
        boundary.close()
    assert not boundary.seen_send


def test_live_participant_refuses_clone_before_next_boundary(tmp_path: Path):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    first = sdk._StageLSendBoundary(state, "first", "GET", "/fixture")
    first.enter()
    first.finish_send()
    authority = Path(str(state) + ".lock")
    replacement = tmp_path / "same-run-clone"
    replacement.write_bytes(authority.read_bytes())
    replacement.chmod(0o600)
    os.replace(replacement, authority)
    with pytest.raises(sdk.StageLIdentityError, match="live participant"):
        sdk._StageLSendBoundary(state, "next", "GET", "/fixture")
    with pytest.raises(sdk.StageLIdentityError, match="live participant"):
        sdk._try_stagel_send_slot(state)


def _fresh_process_admission(state_path, connection):
    try:
        sdk._try_stagel_send_slot(state_path)
    except Exception as error:
        connection.send(("refused", type(error).__name__))
    else:
        connection.send(("admitted", ""))
    finally:
        connection.close()


@pytest.mark.parametrize("violation", ["replay-generation", "clear-stop", "replace-stop"])
def test_fresh_process_refuses_appended_progress_replay(tmp_path: Path, violation):
    state = tmp_path / "state.json"
    sdk.provision_stagel_state(state)
    original = json.loads(state.read_text())
    authority = Path(str(state) + ".lock")
    first_witness = json.loads(authority.read_text().splitlines()[1])
    sdk.trip_stagel_event(state, "residue")
    if violation == "replay-generation":
        replay = first_witness
    else:
        original["generation"] = 2
        if violation == "replace-stop":
            original["stopped"] = {"reason_code": "cleanup-failure"}
        replay = {
            "generation": 2,
            "digest": sdk._stagel_digest(original),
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
