"""Stage L shared send state: readers validate against the authority ceiling.

One send-state file can be shared by a 95-rpm server and a process bound lower: the G1
preview at 15, or a harness reader with ``UNIFI_CONNECTOR_MAX_RPM`` unset (80). The shape
checks use the ceiling (95 sends); admission and trips stay on each process's own cap.
"""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
from pathlib import Path

import httpx
import pytest

import unifi_fabric.client as sdk
from unifi_fabric import _stagel
from unifi_fabric._stagel import provision_stagel_state, record_stagel_response
from unifi_fabric.client import StageLStoppedError
from unifi_fabric.config import Settings

NOW = 1_000_000.0


def _state(tmp_path):
    directory = tmp_path / "authority"
    directory.mkdir(mode=0o700)
    path = str(directory / "send-state")
    _stagel.provision_stagel_state(path)
    return path


def _fill_logical(path, count):
    """A 95-rpm server charges ``count`` logical sends inside one window."""
    for index in range(count):
        assert _stagel._try_stagel_send_slot(path, now=NOW + index * 0.1) == 0.0
    assert len(json.loads(open(path).read())["sends"]) == count


@pytest.mark.parametrize("count", [86, 90, 95])
@pytest.mark.parametrize("reader_cap", [None, "15", "80"])
def test_a_lower_capped_reader_accepts_a_95_rpm_state(monkeypatch, tmp_path, count, reader_cap):
    path = _state(tmp_path)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "95")
    _fill_logical(path, count)
    if reader_cap is None:
        monkeypatch.delenv("UNIFI_CONNECTOR_MAX_RPM")
    else:
        monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", reader_cap)
    assert _stagel.read_stagel_stop(path) is None
    _stagel.raise_if_stagel_stopped(path)


def test_a_lower_capped_process_still_admits_at_its_own_cap(monkeypatch, tmp_path):
    path = _state(tmp_path)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "95")
    _fill_logical(path, 20)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "15")
    # Reading succeeds, but the preview's own budget (15) is already spent: it waits.
    assert _stagel._try_stagel_send_slot(path, now=NOW + 3) > 0


def test_a_state_beyond_the_ceiling_is_still_refused(monkeypatch, tmp_path):
    path = _state(tmp_path)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "95")
    _fill_logical(path, 95)
    state = json.loads(open(path).read())
    state["sends"] = [*state["sends"], NOW + 9.6]  # 96 sends: one past the ceiling
    _stagel._stagel_atomic_write(path, state)
    for cap in (None, "15", "95"):
        if cap is None:
            monkeypatch.delenv("UNIFI_CONNECTOR_MAX_RPM", raising=False)
        else:
            monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", cap)
        with pytest.raises(ValueError, match="invalid timestamps"):
            _stagel.read_stagel_stop(path)


def test_unsorted_or_non_finite_sends_are_still_refused(monkeypatch, tmp_path):
    path = _state(tmp_path)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "95")
    _fill_logical(path, 3)
    state = json.loads(open(path).read())
    state["sends"] = list(reversed(state["sends"]))
    _stagel._stagel_atomic_write(path, state)
    with pytest.raises(ValueError, match="invalid timestamps"):
        _stagel.read_stagel_stop(path)


def test_a_preview_at_15_keeps_the_95_rpm_servers_history(monkeypatch, tmp_path):
    path = _state(tmp_path)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "95")
    for index in range(90):  # the server's physical sends, all inside one window
        assert (
            _stagel.record_stagel_send(path, now=NOW + index * 0.1, observation_id=f"s{index}")
            is None
        )
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "15")
    # One window later the preview sends: its own window holds only its send (no trip), and
    # the server's stamps are still inside the two-window retention.
    assert _stagel.record_stagel_send(path, now=NOW + 70, observation_id="preview") is None
    actual = json.loads(open(path).read())["actual_sends"]
    assert len(actual) == 91  # well above the preview's own 2 * (15 + 1)
    assert _stagel.read_stagel_stop(path) is None
    monkeypatch.delenv("UNIFI_CONNECTOR_MAX_RPM")
    assert _stagel.read_stagel_stop(path) is None


def test_a_preview_at_15_still_trips_at_its_own_cap(monkeypatch, tmp_path):
    path = _state(tmp_path)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "95")
    for index in range(20):
        _stagel.record_stagel_send(path, now=NOW + index * 0.1, observation_id=f"s{index}")
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "15")
    stop = _stagel.record_stagel_send(path, now=NOW + 3, observation_id="preview")
    assert stop == {"reason_code": "send-window"}


def test_a_burst_at_one_cap_still_trips_on_the_next_send(monkeypatch, tmp_path):
    path = _state(tmp_path)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "95")
    for index in range(95):
        assert (
            _stagel.record_stagel_send(path, now=NOW + index * 0.1, observation_id=f"s{index}")
            is None
        )
    stop = _stagel.record_stagel_send(path, now=NOW + 9.6, observation_id="s95")
    assert stop == {"reason_code": "send-window"}


def test_a_late_callback_into_a_full_historical_window_still_trips(monkeypatch, tmp_path):
    path = _state(tmp_path)
    monkeypatch.setenv("UNIFI_CONNECTOR_MAX_RPM", "95")
    for index in range(95):
        _stagel.record_stagel_send(path, now=NOW + index * 0.1, observation_id=f"s{index}")
    _stagel.record_stagel_send(path, now=NOW + 65, observation_id="later")
    # A callback arriving late, stamped inside the earlier full window, makes it 96.
    stop = _stagel.record_stagel_send(path, now=NOW + 9.55, observation_id="late")
    assert stop == {"reason_code": "send-window"}


# ---------------------------------------------------------------------------
# Stage L authority never persists or reports secret-bearing request paths.


def test_secret_route_is_never_persisted_or_returned(tmp_path, monkeypatch):
    monkeypatch.delenv("UNIFI_STAGEL_KNOWN_UPSTREAM", raising=False)
    state = tmp_path / "state"
    provision_stagel_state(state)
    sentinel = "TEST_FAKE_TOKEN"
    path = "/v1/connector/consoles/example/proxy/innerspace/api/import/projects/" + sentinel
    stop = record_stagel_response(state, "POST", 500, path, observation_id="synthetic")
    assert stop["path"] == "<unmatched-route>"
    for value in (
        json.dumps(stop),
        state.read_text(),
        (tmp_path / "state.lock").read_text(),
        str(StageLStoppedError(stop)),
    ):
        assert sentinel not in value


def test_matching_stop_uses_policy_template(tmp_path, monkeypatch):
    from unifi_fabric import _stagel

    template = r"/service/items/[^/]+"
    monkeypatch.setenv("UNIFI_STAGEL_KNOWN_UPSTREAM", "synthetic-policy")
    monkeypatch.setattr(
        _stagel,
        "load_stagel_known_upstream",
        lambda _: [{"method": "POST", "path_regex": template}],
    )
    state = tmp_path / "state"
    provision_stagel_state(state)
    stop = record_stagel_response(
        state,
        "POST",
        429,
        "/service/items/" + "TEST_" + "FAKE_" + "TOKEN",
        observation_id="synthetic",
    )
    assert stop["path"] == template
    assert "TEST_FAKE_TOKEN" not in state.read_text()
    assert "TEST_FAKE_TOKEN" not in (tmp_path / "state.lock").read_text()


# ---------------------------------------------------------------------------
# Shared Stage L safety stops at process and physical-send boundaries.


PATH = "/v1/connector/consoles/AAAAAAAAAAAA:1/proxy/network/integration/v1/sites"


def test_non_http_stop_latches_and_cannot_be_cleared(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    stop = _stagel.trip_stagel_event(state, "binding-failure")
    assert stop["reason_code"] == "binding-failure"
    assert _stagel.read_stagel_stop(state, required=True) == stop
    with pytest.raises(sdk.StageLStoppedError):
        _stagel._try_stagel_send_slot(state)
    with pytest.raises(ValueError):
        _stagel.provision_stagel_state(state)


def test_rolling_response_window_stops_at_90_not_89(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    for index in range(89):
        assert (
            _stagel.record_stagel_response(
                state, "GET", 200, PATH, now=100.0, observation_id=f"fixture-{index}"
            )
            is None
        )
    stop = _stagel.record_stagel_response(
        state, "GET", 200, PATH, now=100.0, observation_id="fixture-89"
    )
    assert stop["reason_code"] == "response-window"
    assert _stagel.read_stagel_stop(state, required=True) == stop
    with pytest.raises(sdk.StageLStoppedError):
        _stagel._try_stagel_send_slot(state, now=100.0)


def test_send_limit_admits_80_and_holds_81_without_claiming_a_send(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    for _ in range(80):
        assert _stagel._try_stagel_send_slot(state, now=100.0) == 0
    assert _stagel._try_stagel_send_slot(state, now=100.0) > 0
    assert _stagel.read_stagel_stop(state, required=True) is None


def _read_after_restart(path: str, conn) -> None:
    try:
        stop = _stagel.read_stagel_stop(path, required=True)
        try:
            _stagel._try_stagel_send_slot(path)
        except sdk.StageLStoppedError:
            conn.send((stop, "refused"))
        else:
            conn.send((stop, "admitted"))
    finally:
        conn.close()


def test_non_http_stop_persists_in_fresh_process(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    _stagel.trip_stagel_event(state, "cleanup-failure")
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
    old_acquire = _stagel.acquire_stagel_send_slot

    async def acquire_then_pause(*args, **kwargs):
        waited = await old_acquire(*args, **kwargs)
        sender.send("ready")
        release.wait()
        return waited

    _stagel.acquire_stagel_send_slot = acquire_then_pause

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
    _stagel.provision_stagel_state(state)
    ctx = multiprocessing.get_context("spawn")
    release = ctx.Event()
    reader, sender = ctx.Pipe(duplex=False)
    child = ctx.Process(target=_paused_sender, args=(str(state), release, sender))
    child.start()
    sender.close()
    try:
        assert reader.recv() == "ready"
        _stagel.record_stagel_response(state, "GET", 429, PATH)
        release.set()
        outcome = reader.recv()
        assert outcome == "refused"
    finally:
        release.set()
        child.join()
    assert child.exitcode == 0


def test_duplicate_response_callbacks_count_one_physical_response(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    for index in range(89):
        for _ in range(2):
            assert (
                _stagel.record_stagel_response(
                    state, "GET", 200, PATH, now=100.0, observation_id=f"physical-{index}"
                )
                is None
            )
    stop = _stagel.record_stagel_response(
        state, "GET", 200, PATH, now=100.0, observation_id="physical-89"
    )
    assert stop["reason_code"] == "response-window"


def test_first_non_http_stop_cannot_be_overwritten(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    first = _stagel.trip_stagel_event(state, "binding-failure")
    second = _stagel.trip_stagel_event(state, "cleanup-failure")
    assert first == second == _stagel.read_stagel_stop(state, required=True)
    assert first["reason_code"] == "binding-failure"


def test_old_responses_age_out_without_clearing_a_stop(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    for index in range(89):
        assert (
            _stagel.record_stagel_response(
                state, "GET", 200, PATH, now=100.0, observation_id=f"old-{index}"
            )
            is None
        )
    assert (
        _stagel.record_stagel_response(state, "GET", 200, PATH, now=160.0, observation_id="fresh")
        is None
    )
    stop = _stagel.trip_stagel_event(state, "residue")
    assert (
        _stagel.record_stagel_response(state, "GET", 200, PATH, now=220.0, observation_id="later")
        == stop
    )


def test_actual_send_observation_stops_at_81_not_80(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    for index in range(80):
        assert (
            _stagel.record_stagel_send(state, now=100.0, observation_id=f"actual-send-{index}")
            is None
        )
    stop = _stagel.record_stagel_send(state, now=100.0, observation_id="actual-send-80")
    assert stop["reason_code"] == "send-window"
    with pytest.raises(sdk.StageLStoppedError):
        _stagel._try_stagel_send_slot(state, now=100.0)


def test_conflicting_response_identity_latches_binding_failure(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    assert (
        _stagel.record_stagel_response(
            state, "GET", 200, PATH, now=100.0, observation_id="same-event"
        )
        is None
    )
    stop = _stagel.record_stagel_response(
        state, "POST", 200, PATH, now=100.0, observation_id="same-event"
    )
    assert stop["reason_code"] == "binding-failure"
    with pytest.raises(sdk.StageLStoppedError):
        _stagel._try_stagel_send_slot(state, now=100.0)


def test_unknown_stop_reason_is_refused_without_latching(tmp_path: Path):
    state = tmp_path / "authority.json"
    _stagel.provision_stagel_state(state)
    with pytest.raises(ValueError):
        _stagel.trip_stagel_event(state, "not-an-approved-reason")
    assert _stagel.read_stagel_stop(state, required=True) is None


async def test_client_without_stagel_environment_never_uses_authority(monkeypatch):
    monkeypatch.delenv("UNIFI_STAGEL_SEND_STATE", raising=False)

    def unexpected(*args, **kwargs):
        pytest.fail("normal client called the Stage L authority")

    monkeypatch.setattr(_stagel, "record_stagel_response", unexpected)
    monkeypatch.setattr(_stagel, "acquire_stagel_send_slot", unexpected)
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
