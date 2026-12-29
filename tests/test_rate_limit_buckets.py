"""Rate-limit buckets: connector consoles, every other /v1 route, and /ea.

The connector keeps its per-console budget (95 by default, 1-100). Every other /v1/*
route shares one process-wide budget capped at 9,000 per minute, and /ea/* another at
80 per minute. Stage L counts only console sends: a send in the other buckets joins neither
console window and no cap proof, but a 429 or an unknown 5xx on it still latches the stop.
"""

from __future__ import annotations

import json
import time
from contextlib import ExitStack
from typing import Any

import httpx
import pytest

from tools.harness import _stagel
from unifi_fabric import header_credentials, pacing
from unifi_fabric.client import RateLimitError, UniFiClient
from unifi_fabric.config import APIKeyConfig, Settings

CONSOLE = "AABBCCDDEEFF:1"
CONSOLE_ROUTE = f"/v1/connector/consoles/{CONSOLE}/proxy/network/integration/v1/sites"


class FakeTime:
    """A clock whose sleep advances it, installed as the pacer's time source."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += max(seconds, 0.0)


@pytest.fixture
def fake() -> FakeTime:
    fake = FakeTime()
    pacing.set_time_source(fake.clock, fake.sleep)
    return fake


# --- the classifier ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("path", "bucket"),
    [
        (CONSOLE_ROUTE, pacing.CONNECTOR),
        (CONSOLE_ROUTE + "?limit=5", pacing.CONNECTOR),
        ("/v1/connector/consoles/AABBCCDDEEFF%3A1/proxy/x", pacing.CONNECTOR),
        ("/v1/connector%2Fconsoles%2FAABBCCDDEEFF:1%2Fproxy/x", pacing.CONNECTOR),
        ("/v1%2Fconnector%2Fconsoles%2FAABBCCDDEEFF:1%2Fproxy", pacing.CONNECTOR),
        ("/%76%31/connector/consoles/AABBCCDDEEFF:1/proxy", pacing.CONNECTOR),
        ("/v1/connector/%63onsoles/AABBCCDDEEFF:1/proxy", pacing.CONNECTOR),
        ("%252Fv1%252Fconnector%252Fconsoles%252FAABBCCDDEEFF:1%252Fproxy", pacing.CONNECTOR),
        ("/v1/hosts", pacing.V1),
        ("/v1/hosts?pageSize=10", pacing.V1),
        ("/v1/sites", pacing.V1),
        ("/v1/connector/consoles", pacing.V1),
        ("/v1/connector/consoles/", pacing.V1),
        ("/%76%31/hosts", pacing.V1),
        ("%2Fv1%2Fhosts", pacing.V1),
        ("%252Fv1%252Fhosts", pacing.V1),
        ("/ea/hosts", pacing.EA),
        ("/ea/sites?x=1", pacing.EA),
        ("/%65a/hosts", pacing.EA),
        ("%2Fea%2Fhosts", pacing.EA),
        ("/v10/hosts", None),
        ("/eagle/hosts", None),
        ("/api/s/default/stat/device", None),
        ("/proxy/network/v2/api", None),
        ("", None),
        (None, None),
        (7, None),
    ],
)
def test_bucket_for_classifies_every_path_in_one_place(path: Any, bucket: str | None) -> None:
    assert pacing.bucket_for(path) == bucket


@pytest.mark.parametrize(
    "path",
    [
        "/v1/connector/consoles/AABBCCDDEEFF:1/proxy/x",
        "/v1/connector%2Fconsoles%2FAABBCCDDEEFF:1%2Fproxy",
        "/%76%31/connector/consoles/AABBCCDDEEFF:1/proxy",
        "/v1/hosts",
        "/%65a/hosts",
        "/other",
    ],
)
def test_the_connector_bucket_is_exactly_what_console_id_recognizes(path: str) -> None:
    assert (pacing.bucket_for(path) == pacing.CONNECTOR) == (pacing.console_id(path) is not None)


def test_a_nine_round_encoded_connector_path_is_not_a_console_route() -> None:
    # console_id decodes at most 8 rounds; the classifier follows it exactly.
    path = "/v1/connector/consoles/AABBCCDDEEFF:1/proxy".replace("/", "%" + "25" * 8 + "2F")
    assert pacing.console_id(path) is None
    assert pacing.bucket_for(path) is None


def test_process_limiters_are_per_bucket_singletons() -> None:
    v1, ea = pacing.process_limiter(pacing.V1), pacing.process_limiter(pacing.EA)
    assert v1 is pacing.process_limiter(pacing.V1)
    assert ea is pacing.process_limiter(pacing.EA)
    assert v1 is not ea
    assert (v1.max_rpm, ea.max_rpm) == (9000, 80)
    assert pacing.process_limiter(pacing.CONNECTOR) is None
    assert pacing.process_limiter(None) is None
    pacing.reset_registry()
    assert pacing.process_limiter(pacing.V1) is not v1


def test_bucket_limits_scale_with_the_cap() -> None:
    assert pacing.V1_LIMITS == pacing.BucketLimits(
        pacing.V1, 9000, 450, 8100, backoff_drop=900, backoff_floor=5400, backoff_climb=450
    )
    assert pacing.EA_LIMITS == pacing.BucketLimits(
        pacing.EA, 80, 4, 72, backoff_drop=8, backoff_floor=48, backoff_climb=4
    )
    assert pacing.BucketLimits.scaled(pacing.CONNECTOR, 100) == pacing.CONNECTOR_LIMITS


# --- the connector keeps its defaults ---------------------------------------------------------
def test_the_connector_defaults_and_validation_are_unchanged() -> None:
    limits = pacing.CONNECTOR_LIMITS
    assert (limits.ceiling, limits.write_reserve, limits.read_retry_line) == (100, 5, 90)
    assert (limits.backoff_drop, limits.backoff_floor, limits.backoff_climb) == (10, 60, 5)
    assert pacing.DEFAULT_MAX_RPM == 95
    limiter = pacing.limiter_for(CONSOLE)
    assert limiter.limits is pacing.CONNECTOR_LIMITS and limiter.max_rpm == 95
    for bad in (0, 101, True, "x"):
        with pytest.raises(ValueError, match="UNIFI_CONNECTOR_MAX_RPM"):
            pacing.ConsoleLimiter(bad)  # type: ignore[arg-type]
    assert pacing.ConsoleLimiter(100).max_rpm == 100
    with pytest.raises(ValueError, match="1 to 9000"):
        pacing.ConsoleLimiter(9001, pacing.V1_LIMITS)
    with pytest.raises(ValueError, match="1 to 80"):
        pacing.ConsoleLimiter(81, pacing.EA_LIMITS)


async def test_the_connector_backoff_is_unchanged(fake: FakeTime) -> None:
    limiter = pacing.limiter_for(CONSOLE)
    for _ in range(95):
        await limiter.acquire()
    limiter.note_429()
    assert limiter._cap(fake.now) == 85  # count 95 - 10, above the floor of 60
    assert limiter.counters.outside_sender_429 == 0
    # the wait after a 429 on a read is still judged against the 90 line
    assert limiter.read_retry_wait(None, waited_total=0.0) == 60.0


# --- independent windows, on the fake clock ---------------------------------------------------
async def test_the_v1_bucket_admits_9000_and_the_9001st_waits(fake: FakeTime) -> None:
    limiter = pacing.process_limiter(pacing.V1)
    assert limiter is not None
    for _ in range(9000):
        assert await limiter.acquire() == 0.0
    assert fake.slept == [] and limiter.count() == 9000
    waited = await limiter.acquire()
    assert waited == pacing.WINDOW_SECONDS and fake.slept == [pacing.WINDOW_SECONDS]
    assert limiter.counters.sends == 9001


async def test_the_ea_bucket_admits_80_and_the_81st_waits(fake: FakeTime) -> None:
    limiter = pacing.process_limiter(pacing.EA)
    assert limiter is not None
    for _ in range(80):
        assert await limiter.acquire() == 0.0
    assert fake.slept == []
    assert await limiter.acquire() == pacing.WINDOW_SECONDS
    assert fake.slept == [pacing.WINDOW_SECONDS]


async def test_the_buckets_have_independent_windows(fake: FakeTime) -> None:
    ea, v1 = pacing.process_limiter(pacing.EA), pacing.process_limiter(pacing.V1)
    console = pacing.limiter_for(CONSOLE)
    assert ea is not None and v1 is not None
    for _ in range(80):
        await ea.acquire()
    # A full EA window leaves v1 and the console untouched.
    assert await v1.acquire() == 0.0 and await console.acquire() == 0.0
    assert (v1.count(), console.count(), ea.count()) == (1, 1, 80)
    for _ in range(95):
        await console.acquire()
    assert fake.slept == [pacing.WINDOW_SECONDS]  # only the console's 96th send waited


async def test_a_write_in_a_scaled_bucket_stops_below_its_scaled_reserve(fake: FakeTime) -> None:
    ea = pacing.process_limiter(pacing.EA)
    assert ea is not None
    for _ in range(76):  # 80 - 4: a write is admitted at or below 76 sends
        await ea.acquire()
    assert ea.admission_wait(write=True) == 0.0
    await ea.acquire()
    assert ea.admission_wait(write=True) > 0
    assert ea.admission_wait(write=False) == 0.0  # a read still has its places up to 80


async def test_a_429_backs_off_a_scaled_bucket_to_its_scaled_floor(fake: FakeTime) -> None:
    ea = pacing.ConsoleLimiter(80, pacing.EA_LIMITS)
    for _ in range(80):
        await ea.acquire()
    ea.note_429()
    assert ea._cap(fake.now) == 72  # 80 - 8
    assert ea.counters.outside_sender_429 == 0
    low = pacing.ConsoleLimiter(80, pacing.EA_LIMITS)
    low.note_429()  # an empty window: the floor, and an unseen sender filled it
    assert low._cap(fake.now) == 48 and low.counters.outside_sender_429 == 1
    fake.now += pacing.WINDOW_SECONDS
    assert low._cap(fake.now) == 52  # climbs 4 per minute


# --- through the client -----------------------------------------------------------------------
def _client(handler: Any) -> UniFiClient:
    client = UniFiClient(Settings(api_key="k" * 24))
    http = httpx.AsyncClient(base_url=client._settings.api_base_url, transport=handler)

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    client._get_client = get_client  # type: ignore[method-assign]
    return client


async def test_the_client_routes_each_path_to_its_bucket(fake: FakeTime) -> None:
    client = _client(httpx.MockTransport(lambda _request: httpx.Response(200, json={})))
    try:
        await client.get(CONSOLE_ROUTE)
        await client.get("/v1/hosts")
        await client.get("/v1/sites")
        await client.get("/v1/connector%2Fconsoles%2FAABBCCDDEEFF:1%2Fproxy/x")
        await client.get("/ea/hosts")
        await client.get("/api/unpaced")
    finally:
        await client.close()
    v1, ea = pacing.process_limiter(pacing.V1), pacing.process_limiter(pacing.EA)
    assert v1 is not None and ea is not None
    assert (v1.counters.sends, ea.counters.sends) == (2, 1)
    assert pacing.limiter_for(CONSOLE).counters.sends == 2


async def test_the_81st_ea_request_waits_through_the_client(fake: FakeTime) -> None:
    client = _client(httpx.MockTransport(lambda _request: httpx.Response(200, json={})))
    try:
        for _ in range(81):
            await client.get("/ea/hosts")
    finally:
        await client.close()
    assert fake.slept == [pacing.WINDOW_SECONDS]


# --- Stage L ----------------------------------------------------------------------------------
def _stagel_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Any:
    directory = tmp_path / "authority"
    directory.mkdir(mode=0o700)
    state = directory / "send-state"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    return state


def _read_state(state: Any) -> dict[str, Any]:
    with _stagel._stagel_state(state) as authority:
        assert authority is not None
        return json.loads(json.dumps(authority))


@pytest.mark.parametrize("path", ["/v1/hosts", "/v1/sites", "/ea/hosts"])
async def test_a_non_console_send_does_not_enter_the_console_stagel_window(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, fake: FakeTime, path: str
) -> None:
    state = _stagel_state(monkeypatch, tmp_path)
    client = _client(httpx.MockTransport(lambda _request: httpx.Response(200, json={})))
    try:
        for _ in range(100):  # far over the console window of 80
            await client.get(path)
        authority = _read_state(state)
        assert authority["sends"] == [] and authority.get("actual_sends", []) == []
        assert authority.get("responses", []) == [] and "stopped" not in authority
        # a console send is still charged exactly as before
        await client.get(CONSOLE_ROUTE)
        authority = _read_state(state)
        assert len(authority["sends"]) == 1 and len(authority["actual_sends"]) == 1
        assert len(authority["responses"]) == 1
    finally:
        await client.close()
    assert _stagel.read_stagel_stop(state) is None


async def test_non_console_sends_leave_the_whole_console_window_free(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, fake: FakeTime
) -> None:
    state = _stagel_state(monkeypatch, tmp_path)
    moment = time.monotonic()
    for _ in range(79):
        assert _stagel._try_stagel_send_slot(state, now=moment) == 0
    client = _client(httpx.MockTransport(lambda _request: httpx.Response(200, json={})))
    try:
        await client.get("/v1/hosts")
        await client.get("/ea/hosts")
        assert len(_read_state(state)["sends"]) == 79
        # the 80th logical place is still free for a console send
        await client.get(CONSOLE_ROUTE)
        assert len(_read_state(state)["sends"]) == 80
    finally:
        await client.close()


@pytest.mark.parametrize("path", ["/v1/hosts", "/ea/hosts", CONSOLE_ROUTE])
@pytest.mark.parametrize("status", [429, 500])
async def test_a_429_or_5xx_on_any_bucket_still_latches_the_stagel_stop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, fake: FakeTime, path: str, status: int
) -> None:
    state = _stagel_state(monkeypatch, tmp_path)
    client = _client(httpx.MockTransport(lambda _request: httpx.Response(status, json={})))
    try:
        with pytest.raises(Exception, match=str(status)) as raised:
            await client.get(path)
        assert isinstance(raised.value, RateLimitError) or status == 500
        stop = _stagel.read_stagel_stop(state)
        assert stop is not None and stop["status"] == status and stop["method"] == "GET"
        # the stop refuses the next send in every bucket
        for other in ("/v1/hosts", "/ea/hosts", CONSOLE_ROUTE):
            with pytest.raises(_stagel.StageLStoppedError):
                await client.get(other)
    finally:
        await client.close()
    authority = _read_state(state)
    counted = path == CONSOLE_ROUTE
    assert len(authority.get("responses", [])) == int(counted)
    assert len(authority.get("actual_sends", [])) == int(counted)


async def test_the_observation_names_the_bucket(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    fake: FakeTime,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _stagel_state(monkeypatch, tmp_path)
    client = _client(httpx.MockTransport(lambda _request: httpx.Response(200, json={})))
    caplog.set_level("INFO", logger="unifi_fabric.client")
    try:
        await client.get("/v1/hosts")
        await client.get("/ea/hosts")
        await client.get(CONSOLE_ROUTE)
        await client.get("/api/unpaced")
    finally:
        await client.close()
    records = [
        json.loads(record.getMessage().split("STAGEL_OBSERVATION ", 1)[1])
        for record in caplog.records
        if "STAGEL_OBSERVATION " in record.getMessage()
    ]
    assert [(r["event"], r["bucket"]) for r in records] == [
        (event, bucket)
        for bucket in ("v1", "ea", "connector", "unpaced")
        for event in ("send", "response")
    ]


def test_stagel_counts_an_unclassified_path_as_before(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    state = _stagel_state(monkeypatch, tmp_path)
    boundary = _stagel._StageLSendBoundary(state, "plain", "GET", "/fixture")
    assert boundary.counted
    assert not _stagel._StageLSendBoundary(state, "v1", "GET", "/v1/hosts").counted
    assert not _stagel._StageLSendBoundary(state, "ea", "GET", "/ea/hosts?x=1").counted
    assert _stagel._StageLSendBoundary(state, "c", "GET", CONSOLE_ROUTE).counted


@pytest.mark.parametrize(("path", "bucket"), [("/v1/hosts", pacing.V1), ("/ea/hosts", pacing.EA)])
async def test_tenant_backoff_survives_cache_pressure_without_delaying_other_keys(
    path: str, bucket: str, fake: FakeTime, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastmcp.exceptions import ToolError

    monkeypatch.setenv("UNIFI_KEY_MODE", "header")
    monkeypatch.setattr(pacing, "MAX_TENANT_LIMITERS", 2)
    a = APIKeyConfig(label="same", key="synthetic-tenant-a")
    b = APIKeyConfig(label="same", key="synthetic-tenant-b")
    client = UniFiClient(Settings())

    def make_client(key: APIKeyConfig) -> httpx.AsyncClient:
        def handle(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(429 if key.key == a.key else 200, json={})

        return httpx.AsyncClient(
            base_url=client._settings.api_base_url, transport=httpx.MockTransport(handle)
        )

    monkeypatch.setattr(client, "_new_http_client", make_client)

    def limiter(key: APIKeyConfig) -> pacing.ConsoleLimiter:
        state = pacing.process_limiter(
            bucket, key_digest=header_credentials.full_key_digest(key.key)
        )
        assert state is not None
        return state

    try:
        await client.request("GET", path, key=b, max_retries=0)
        tenant_b = limiter(b)
        with pytest.raises(RateLimitError):
            await client.request("GET", path, key=a, max_retries=0)
        tenant_a = limiter(a)
        # The same key under a different label still has its own original backoff.
        alias = APIKeyConfig(label="alias", key=a.key)
        assert limiter(alias) is tenant_a
        assert tenant_a.counters.throttled_429 == 1
        assert tenant_b.counters.throttled_429 == 0
        c = APIKeyConfig(label="third", key="synthetic-new-identity")
        with pytest.raises(ToolError, match="pacing is at capacity"):
            await client.request("GET", path, key=c, max_retries=0)
        await client.request("GET", path, key=b, max_retries=0)
        assert limiter(b) is tenant_b
        assert tenant_b.count() == 2
        assert fake.slept == []
        fake.now += pacing.WINDOW_SECONDS
        await client.request("GET", path, key=c, max_retries=0)
        assert limiter(a) is tenant_a
    finally:
        await client.close()


def test_console_lru_evicts_idle_entries_and_keeps_borrowed_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pacing, "MAX_CONSOLE_LIMITERS", 3)
    with ExitStack() as lease:
        borrowed = pacing.limiter_for("a", lease=lease)
        old = pacing.limiter_for("b")
        recent = pacing.limiter_for("c")
        assert pacing.limiter_for("B") is old
        pacing.limiter_for("d")
        assert pacing.limiter_for("a") is borrowed
        assert pacing.limiter_for("b") is old
        assert pacing.limiter_for("c") is not recent
