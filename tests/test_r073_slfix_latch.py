"""Shared Stage L safety stops at process and physical-send boundaries."""

from __future__ import annotations

import asyncio
import multiprocessing
import os
from pathlib import Path

import httpx
import pytest

import unifi_fabric.client as sdk
from unifi_fabric.config import Settings

PATH = "/v1/connector/consoles/AAAAAAAAAAAA:1/proxy/network/integration/v1/sites"


def test_non_http_stop_latches_and_cannot_be_cleared(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    stop = sdk.trip_stagel_event(state, "binding-failure")
    assert stop["reason_code"] == "binding-failure"
    assert sdk.read_stagel_stop(state, required=True) == stop
    with pytest.raises(sdk.StageLStoppedError):
        sdk._try_stagel_send_slot(state)
    with pytest.raises(ValueError):
        sdk.provision_stagel_state(state)


def test_rolling_response_window_stops_at_90_not_89(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    for index in range(89):
        assert (
            sdk.record_stagel_response(
                state, "GET", 200, PATH, now=100.0, observation_id=f"fixture-{index}"
            )
            is None
        )
    stop = sdk.record_stagel_response(
        state, "GET", 200, PATH, now=100.0, observation_id="fixture-89"
    )
    assert stop["reason_code"] == "response-window"
    assert sdk.read_stagel_stop(state, required=True) == stop
    with pytest.raises(sdk.StageLStoppedError):
        sdk._try_stagel_send_slot(state, now=100.0)


def test_send_limit_admits_80_and_holds_81_without_claiming_a_send(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    for _ in range(80):
        assert sdk._try_stagel_send_slot(state, now=100.0) == 0
    assert sdk._try_stagel_send_slot(state, now=100.0) > 0
    assert sdk.read_stagel_stop(state, required=True) is None


def _read_after_restart(path: str, conn) -> None:
    try:
        stop = sdk.read_stagel_stop(path, required=True)
        try:
            sdk._try_stagel_send_slot(path)
        except sdk.StageLStoppedError:
            conn.send((stop, "refused"))
        else:
            conn.send((stop, "admitted"))
    finally:
        conn.close()


def test_non_http_stop_persists_in_fresh_process(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    sdk.trip_stagel_event(state, "cleanup-failure")
    ctx = multiprocessing.get_context("spawn")
    reader, sender = ctx.Pipe(duplex=False)
    child = ctx.Process(target=_read_after_restart, args=(str(state), sender))
    child.start()
    sender.close()
    stop, admission = reader.recv()
    child.join()
    assert child.exitcode == 0
    assert stop["reason_code"] == "cleanup-failure"
    assert admission == "refused"


def _paused_sender(path: str, release, sender) -> None:
    os.environ["UNIFI_STAGEL_SEND_STATE"] = path
    old_acquire = sdk.acquire_stagel_send_slot

    async def acquire_then_pause(*args, **kwargs):
        waited = await old_acquire(*args, **kwargs)
        sender.send("ready")
        release.wait()
        return waited

    sdk.acquire_stagel_send_slot = acquire_then_pause

    async def run():
        client = sdk.UniFiClient(Settings(api_key="x" * 24))

        async def handler(request):
            sender.send("physical-send")
            return httpx.Response(200, json={})

        http = httpx.AsyncClient(
            transport=httpx.MockTransport(handler), base_url="https://fixture.invalid"
        )

        async def get_client(_key):
            return http

        client._get_client = get_client
        try:
            await client.get(PATH)
        except sdk.StageLStoppedError:
            sender.send("refused")
        finally:
            await http.aclose()

    try:
        asyncio.run(run())
    except BaseException as error:
        sender.send("error:" + type(error).__name__)
    finally:
        sender.close()


def test_sender_admitted_before_http_trip_cannot_send_after_trip(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    ctx = multiprocessing.get_context("spawn")
    release = ctx.Event()
    reader, sender = ctx.Pipe(duplex=False)
    child = ctx.Process(target=_paused_sender, args=(str(state), release, sender))
    child.start()
    sender.close()
    try:
        assert reader.recv() == "ready"
        sdk.record_stagel_response(state, "GET", 429, PATH)
        release.set()
        outcome = reader.recv()
        assert outcome == "refused"
    finally:
        release.set()
        child.join()
    assert child.exitcode == 0


def test_duplicate_response_callbacks_count_one_physical_response(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    for index in range(89):
        for _ in range(2):
            assert (
                sdk.record_stagel_response(
                    state, "GET", 200, PATH, now=100.0, observation_id=f"physical-{index}"
                )
                is None
            )
    stop = sdk.record_stagel_response(
        state, "GET", 200, PATH, now=100.0, observation_id="physical-89"
    )
    assert stop["reason_code"] == "response-window"


def test_first_non_http_stop_cannot_be_overwritten(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    first = sdk.trip_stagel_event(state, "binding-failure")
    second = sdk.trip_stagel_event(state, "cleanup-failure")
    assert first == second == sdk.read_stagel_stop(state, required=True)
    assert first["reason_code"] == "binding-failure"


def test_old_responses_age_out_without_clearing_a_stop(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    for index in range(89):
        assert (
            sdk.record_stagel_response(
                state, "GET", 200, PATH, now=100.0, observation_id=f"old-{index}"
            )
            is None
        )
    assert (
        sdk.record_stagel_response(state, "GET", 200, PATH, now=160.0, observation_id="fresh")
        is None
    )
    stop = sdk.trip_stagel_event(state, "residue")
    assert (
        sdk.record_stagel_response(state, "GET", 200, PATH, now=220.0, observation_id="later")
        == stop
    )


def test_actual_send_observation_stops_at_81_not_80(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    for index in range(80):
        assert (
            sdk.record_stagel_send(state, now=100.0, observation_id=f"actual-send-{index}") is None
        )
    stop = sdk.record_stagel_send(state, now=100.0, observation_id="actual-send-80")
    assert stop["reason_code"] == "send-window"
    with pytest.raises(sdk.StageLStoppedError):
        sdk._try_stagel_send_slot(state, now=100.0)


def test_conflicting_response_identity_latches_binding_failure(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    assert (
        sdk.record_stagel_response(state, "GET", 200, PATH, now=100.0, observation_id="same-event")
        is None
    )
    stop = sdk.record_stagel_response(
        state, "POST", 200, PATH, now=100.0, observation_id="same-event"
    )
    assert stop["reason_code"] == "binding-failure"
    with pytest.raises(sdk.StageLStoppedError):
        sdk._try_stagel_send_slot(state, now=100.0)


def test_unknown_stop_reason_is_refused_without_latching(tmp_path: Path):
    state = tmp_path / "authority.json"
    sdk.provision_stagel_state(state)
    with pytest.raises(ValueError):
        sdk.trip_stagel_event(state, "not-an-approved-reason")
    assert sdk.read_stagel_stop(state, required=True) is None


async def test_client_without_stagel_environment_never_uses_authority(monkeypatch):
    monkeypatch.delenv("UNIFI_STAGEL_SEND_STATE", raising=False)

    def unexpected(*args, **kwargs):
        pytest.fail("normal client called the Stage L authority")

    monkeypatch.setattr(sdk, "record_stagel_response", unexpected)
    monkeypatch.setattr(sdk, "acquire_stagel_send_slot", unexpected)
    client = sdk.UniFiClient(Settings(api_key="x" * 24))
    calls = []

    async def handler(request):
        calls.append((request.method, request.url.path))
        return httpx.Response(200, json={"data": []})

    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://fixture.invalid"
    )

    async def get_client(_key):
        return http

    monkeypatch.setattr(client, "_get_client", get_client)
    try:
        await client.get(PATH)
    finally:
        await http.aclose()
    assert calls == [("GET", PATH)]
