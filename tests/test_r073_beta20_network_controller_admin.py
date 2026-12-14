"""Stored-backup producer: poll with reads only, guard retention, never retry writes."""

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from unifi_fabric import pacing
from unifi_fabric.client import (
    DRY_RUN_MESSAGE,
    ClassicApiError,
    RateLimitError,
    ResponseShapeError,
    UniFiConnectionError,
    UniFiHTTPError,
    UpstreamErrorBodyError,
)
from unifi_fabric.families.network import network_controller_admin as admin

OLD = {"filename": "old.unf", "time": 1}
NEW = {"filename": "new.unf", "time": 2, "backup_id": "new-id"}
LISTING = json.loads(
    (Path(__file__).parent / "fixtures/synthetic/stored_backup_listing.json").read_text()
)["body"]


def _http(status):
    return UniFiHTTPError(f"HTTP {status} upstream reason", status=status)


RECOVERABLE = {
    "http-500": _http(500),
    "http-502": _http(502),
    "http-503": _http(503),
    "http-504": _http(504),
    "connect": UniFiConnectionError("connect failed", request_sent=False),
    "dropped": UniFiConnectionError("connection dropped", request_sent=True),
    "timeout": TimeoutError("read timed out"),
}
FINAL = {
    "http-400": _http(400),
    "http-403": _http(403),
    "http-404": _http(404),
    "rate-limit": RateLimitError("rate limited upstream reason"),
    "rc-error": ClassicApiError("meta.rc error upstream reason"),
    "error-envelope": UpstreamErrorBodyError("error body upstream reason"),
    "shape": ResponseShapeError("wrong field type upstream reason"),
    "listing-shape": UniFiConnectionError("Invalid stored-backup listing: upstream reason"),
}


def setup(monkeypatch, reads, limit=5):
    client = AsyncMock()
    registry = AsyncMock()
    monkeypatch.setattr(admin, "_site", AsyncMock(return_value=(None, "host", "default")))
    client.get.return_value = {"data": [{"autobackup_max_files": limit}]}
    listed = AsyncMock(side_effect=reads)
    monkeypatch.setattr(admin, "_stored_backup_listing", listed, raising=False)
    command = AsyncMock(return_value={"meta": {"rc": "ok"}, "data": [{"backup_id": "new-id"}]})
    monkeypatch.setattr(admin, "classic_command", command)
    return client, registry, listed, command


@pytest.mark.parametrize("failure", RECOVERABLE)
async def test_recoverable_read_failure_means_not_yet_and_never_repeats_write(monkeypatch, failure):
    client, registry, listed, command = setup(
        monkeypatch, [[OLD], RECOVERABLE[failure], [OLD], [OLD, NEW]]
    )
    result = await admin.create_stored_backup(client, registry, "h", "s")
    assert result["_retention"]["settled"] is True
    assert result["_retention"]["newlyListed"] == ["new.unf"]
    assert result["_polls"] == 3
    assert len(result["_retention"]["readErrors"]) == 1
    assert "_readAfterError" not in result
    assert listed.await_count == 4
    command.assert_awaited_once()
    assert result["data"] == [{"backup_id": "new-id"}]


@pytest.mark.parametrize("failure", FINAL)
async def test_final_read_failure_stops_at_once_with_write_response(monkeypatch, failure):
    client, registry, listed, command = setup(monkeypatch, [[OLD], FINAL[failure], [OLD, NEW]])
    result = await admin.create_stored_backup(client, registry, "h", "s")
    assert result["data"] == command.return_value["data"]
    assert str(FINAL[failure]) in result["_readAfterError"]
    assert result["_retention"]["settled"] is False
    assert result["_polls"] == 1
    assert listed.await_count == 2
    command.assert_awaited_once()


@pytest.mark.parametrize(
    ("args", "expected"), [({}, [0, 5, 10]), ({"poll_interval_seconds": 7}, [0, 7, 14])]
)
async def test_pauses_before_the_first_and_each_later_listing(monkeypatch, args, expected):
    client, registry, listed, command = setup(monkeypatch, [])
    start = pacing.monotonic()
    seen = []
    reads = iter([[OLD], [OLD], [OLD, NEW]])

    async def listing(*_):
        seen.append(pacing.monotonic() - start)
        return next(reads)

    listed.side_effect = listing
    result = await admin.create_stored_backup(client, registry, "h", "s", **args)
    assert seen == expected
    assert (result["_poll_count"], result["_polls"]) == (12, 2)


async def test_first_new_filename_settles(monkeypatch):
    client, registry, listed, command = setup(monkeypatch, [[OLD], [OLD, NEW]])
    result = await admin.create_stored_backup(client, registry, "h", "s")
    assert result["_retention"]["settled"] is True
    assert result["_polls"] == 1


@pytest.mark.parametrize("later", [[OLD], [{**OLD, "time": 2}], []])
async def test_no_new_filename_never_settles_and_reads_stop_at_poll_count(monkeypatch, later):
    client, registry, listed, command = setup(monkeypatch, [[OLD]] + [later] * 3)
    result = await admin.create_stored_backup(client, registry, "h", "s", poll_count=3)
    assert result["_retention"]["settled"] is False
    assert result["_polls"] == 3
    assert "_readAfterError" not in result
    command.assert_awaited_once()


@pytest.mark.parametrize(
    ("reads", "reported"),
    [
        ([_http(503), _http(503), _http(503)], True),
        ([_http(503), [OLD], [OLD]], False),
        ([[OLD], [OLD], _http(503)], True),
    ],
)
async def test_read_error_is_reported_only_without_a_later_success(monkeypatch, reads, reported):
    client, registry, listed, command = setup(monkeypatch, [[OLD], *reads])
    result = await admin.create_stored_backup(client, registry, "h", "s", poll_count=3)
    assert result["_retention"]["settled"] is False
    assert result["_retention"]["readErrors"]
    assert ("_readAfterError" in result) is reported


async def test_slow_listing_is_never_cut_off_by_elapsed_time(monkeypatch):
    client, registry, listed, command = setup(monkeypatch, [])
    calls = []

    async def listing(*_):
        calls.append(None)
        if len(calls) == 1:
            return [OLD]
        await pacing.sleep(10_000)  # a very late answer is still used
        return [OLD, NEW]

    listed.side_effect = listing
    result = await admin.create_stored_backup(client, registry, "h", "s", poll_count=1)
    assert result["_retention"]["settled"] is True
    assert "_readAfterError" not in result
    command.assert_awaited_once()


@pytest.mark.parametrize(("limit", "writes"), [(5, 1), (4, 1), (3, 0)])
async def test_retention_preflight_counts_listed_autobackups(monkeypatch, limit, writes):
    client, registry, listed, command = setup(monkeypatch, [], limit)
    monkeypatch.undo()
    monkeypatch.setattr(admin, "_site", AsyncMock(return_value=(None, "host", "default")))
    added = {**LISTING["data"][-1], "filename": "added.unf"}
    after = {**LISTING, "data": [*LISTING["data"], added]}
    monkeypatch.setattr(admin, "post_read", AsyncMock(side_effect=[LISTING, after]))
    monkeypatch.setattr(admin, "classic_command", command)
    if not writes:
        with pytest.raises(ValueError, match="retention"):
            await admin.create_stored_backup(client, registry, "h", "s")
    else:
        result = await admin.create_stored_backup(client, registry, "h", "s")
        assert result["_retention"]["listedBefore"] == LISTING["data"]
        assert result["_retention"]["newlyListed"] == ["added.unf"]
        assert result["_retention"]["settled"] is True
    assert command.await_count == writes


async def test_delete_takes_the_filename_of_a_listed_entry(monkeypatch):
    command = AsyncMock(return_value={"meta": {"rc": "ok"}, "data": []})
    monkeypatch.setattr(admin, "classic_command", command)
    monkeypatch.setattr(
        admin, "resolve_site_slug", AsyncMock(return_value=(None, "host", "default"))
    )
    filename = LISTING["data"][0]["filename"]
    result = await admin.delete_controller_backup(AsyncMock(), AsyncMock(), "h", "s", filename)
    assert command.await_args.args[4:6] == ("delete-backup", {"filename": filename})
    assert result["deleted"] is True


@pytest.mark.parametrize("limit", [None, True, "5", 0, -1, 1])
async def test_retention_guard_refuses_unknown_or_full_before_write(monkeypatch, limit):
    client, registry, listed, command = setup(monkeypatch, [[OLD]], limit)
    with pytest.raises(ValueError, match="retention"):
        await admin.create_stored_backup(client, registry, "h", "s")
    command.assert_not_awaited()


async def test_preflight_failure_sends_no_write(monkeypatch):
    client, registry, listed, command = setup(
        monkeypatch, [UniFiConnectionError("HTTP 503", status=503)]
    )
    with pytest.raises(UniFiConnectionError):
        await admin.create_stored_backup(client, registry, "h", "s")
    command.assert_not_awaited()


async def test_write_failure_is_never_retried(monkeypatch):
    client, registry, listed, command = setup(monkeypatch, [[OLD]])
    command.side_effect = UniFiConnectionError("write uncertain", request_sent=True)
    with pytest.raises(UniFiConnectionError, match="write uncertain"):
        await admin.create_stored_backup(client, registry, "h", "s")
    command.assert_awaited_once()
    assert listed.await_count == 1


@pytest.mark.parametrize(
    "args",
    [
        {"days": 1.5},
        {"days": True},
        {"poll_count": 0},
        {"poll_count": True},
        {"poll_count": 2.5},
        {"poll_count": 101},
        {"poll_interval_seconds": -1},
        {"poll_interval_seconds": True},
        {"poll_interval_seconds": float("inf")},
    ],
)
async def test_invalid_input_fails_before_resolution(monkeypatch, args):
    client, registry, listed, command = setup(monkeypatch, [])
    with pytest.raises(ValueError):
        await admin.create_stored_backup(client, registry, "h", "s", **args)
    admin._site.assert_not_awaited()


async def test_dry_run_does_not_poll(monkeypatch):
    client, registry, listed, command = setup(monkeypatch, [[OLD]])
    command.return_value = {
        "status": "dry_run",
        "dryRun": True,
        "sent": False,
        "message": DRY_RUN_MESSAGE,
        "preview": {},
    }
    result = await admin.create_stored_backup(client, registry, "h", "s")
    assert result == command.return_value
    assert listed.await_count == 1


@pytest.mark.parametrize("data", [[{}], [{"filename": "same"}, {"filename": "same"}], [42], "bad"])
async def test_malformed_listing_refuses_before_write(monkeypatch, data):
    client = AsyncMock()

    monkeypatch.setattr(
        admin,
        "post_read",
        AsyncMock(return_value={"meta": {"rc": "ok"}, "data": data}),
        raising=False,
    )
    with pytest.raises(UniFiConnectionError):
        await admin._stored_backup_listing(client, None, "host", "default")


async def test_nonfirst_key_used_for_preflight_write_and_all_polls(
    monkeypatch, multikey_client, multikey_registry
):
    from tests.test_multikey_routing import _seed_host_caches, _stub_resolution

    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, "console-beta-1")
    listing = AsyncMock(side_effect=[[], [NEW]])
    command = AsyncMock(return_value={"meta": {"rc": "ok"}, "data": []})
    monkeypatch.setattr(admin, "_stored_backup_listing", listing, raising=False)
    monkeypatch.setattr(admin, "classic_command", command)
    monkeypatch.setattr(
        multikey_client, "get", AsyncMock(return_value={"data": [{"autobackup_max_files": 5}]})
    )
    await admin.create_stored_backup(multikey_client, multikey_registry, "Beta-Branch", "Default")
    key = multikey_client.get_key_by_label("beta")
    assert all(call.args[1] == key for call in listing.await_args_list)
    assert command.await_args.kwargs["key"] == key
    assert multikey_client.get.await_args.kwargs["key"] == key


@pytest.mark.parametrize("days", [-1, 0, 30])
async def test_valid_days_pass_through_and_spare_capacity_allows_write(monkeypatch, days):
    client, registry, listed, command = setup(monkeypatch, [[OLD], [OLD, NEW]], 2)
    await admin.create_stored_backup(client, registry, "h", "s", days=days)
    assert command.await_args.args[5] == {"days": days}


async def test_failed_retention_read_sends_no_write(monkeypatch):
    client, registry, listed, command = setup(monkeypatch, [[OLD]])
    client.get.side_effect = UniFiConnectionError("retention read unavailable", status=503)
    with pytest.raises(UniFiConnectionError, match="retention read unavailable"):
        await admin.create_stored_backup(client, registry, "h", "s")
    command.assert_not_awaited()


async def test_retention_preflight_metadata_is_preserved(monkeypatch):
    before = {**OLD, "probe": "preflight-listing-record"}
    settings = {"data": [{"autobackup_max_files": 5, "probe": "retention-setting-record"}]}
    client, registry, listed, command = setup(monkeypatch, [[before], [OLD, NEW]])
    client.get.return_value = settings
    result = await admin.create_stored_backup(client, registry, "h", "s")
    assert result["_retention"]["listedBefore"] == [before]
    assert result["_retention"]["settings"] == settings


async def test_days_forwards_schema_valid_negative_integer_to_controller(monkeypatch):
    client, registry, listed, command = setup(monkeypatch, [[OLD], [OLD, NEW]], 2)
    await admin.create_stored_backup(client, registry, "h", "s", days=-2)
    assert command.await_args.args[5] == {"days": -2}


async def test_listing_transport_uses_nonfirst_key_on_every_preflight_and_poll(
    monkeypatch, multikey_client, multikey_registry
):
    import json

    import httpx

    from tests.test_multikey_routing import _seed_host_caches, _stub_resolution

    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, "console-beta-1")
    requests = []
    listings = iter([[], [NEW]])

    def upstream(request):
        requests.append(request)
        assert request.headers["x-api-key"] == multikey_client.get_key_by_label("beta").key
        if request.method == "GET":
            data = [{"autobackup_max_files": 5}]
        elif json.loads(request.content)["cmd"] == "list-backups":
            data = next(listings)
        else:
            data = [{"backup_id": NEW["backup_id"]}]
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": data})

    transport = httpx.MockTransport(upstream)

    async def handle_request(self, request):
        return await transport.handle_async_request(request)

    # Keep the real client's key selection and header construction; replace only I/O.
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle_request)
    try:
        result = await admin.create_stored_backup(
            multikey_client, multikey_registry, "Beta-Branch", "Default"
        )
        assert result["_retention"]["settled"] is True
        bodies = [json.loads(req.content) for req in requests if req.method == "POST"]
        assert [body["cmd"] for body in bodies] == [
            "list-backups",
            "async-backup",
            "list-backups",
        ]
        assert len(requests) == 4
    finally:
        await multikey_client.close()


async def test_boolean_retention_with_empty_listing_refuses_before_write(monkeypatch):
    client, registry, listed, command = setup(monkeypatch, [[]], True)
    with pytest.raises(ValueError, match="retention"):
        await admin.create_stored_backup(client, registry, "h", "s")
    command.assert_not_awaited()
