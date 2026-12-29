"""The stages of ``UniFiClient._request``: pre-flight, admission, one send, retry, and the hooks.

Each stage is driven on its own where it can be, and through the public request methods where
the behaviour spans stages. Every upstream is an in-memory transport.
"""

from __future__ import annotations

import asyncio
import gzip
import importlib
import subprocess
import sys
import traceback
from collections.abc import Callable, Iterator
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from tools.harness import _b15_handoff, _stagel
from unifi_fabric import _harness_hook, pacing
from unifi_fabric import client as client_module
from unifi_fabric._mutation_guard import WriteNotSentError, _SendAdmissionChanged
from unifi_fabric.client import (
    ClassicApiError,
    RateLimitError,
    UniFiClient,
    UniFiConnectionError,
    UniFiHTTPError,
    UpstreamErrorBodyError,
    _RequestPlan,
    _SendAttempt,
    _SendRecord,
)
from unifi_fabric.config import APIKeyConfig, Settings
from unifi_fabric.console_keys import HostOwner
from unifi_fabric.read_only import ReadOnlyModeError
from unifi_fabric.redaction import REDACTION_MASK

KEY = "stage-test-key-000000000001"
CONSOLE = "AABBCCDDEEFF:1"
CLASSIC = f"/v1/connector/consoles/{CONSOLE}/proxy/network/api/s/default/rest/networkconf"
V2 = f"/v1/connector/consoles/{CONSOLE}/proxy/network/v2/api/site/default/trafficrules"
SITE_MANAGER = "/v1/sites"

Answer = httpx.Response | Exception


class Upstream:
    """Answers from a list (the last one repeats) and records every request that reached it."""

    def __init__(self, *answers: Answer | Callable[[httpx.Request], Any], **settings: Any) -> None:
        self.answers = list(answers) or [httpx.Response(200, json={"data": []})]
        self.requests: list[httpx.Request] = []
        if "api_keys" not in settings:
            settings["api_key"] = KEY
        self.client = UniFiClient(Settings(**settings))
        self.http = httpx.AsyncClient(
            base_url="https://api.ui.com", transport=httpx.MockTransport(self._serve)
        )
        self.client._get_client = AsyncMock(return_value=self.http)  # type: ignore[method-assign]

    async def _serve(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if callable(answer):
            answer = await answer(request)
        if isinstance(answer, Exception):
            raise answer
        # A fresh response per send: the client closes the one it was given.
        return httpx.Response(answer.status_code, headers=answer.headers, content=answer.content)

    @property
    def methods(self) -> list[str]:
        return [request.method for request in self.requests]


def preflight(client: UniFiClient, method: str, path: str, **given: Any) -> Any:
    options: dict[str, Any] = {
        "key": None,
        "params": None,
        "json": None,
        "files": None,
        "max_retries": None,
        "raise_on_error": True,
        "strip_additive": True,
        "always_write": False,
        "send_json_null": False,
        "accept": None,
        "raw_binary": False,
    }
    return client._preflight(method, path, **{**options, **given})


def limiter() -> pacing.ConsoleLimiter:
    return pacing.limiter_for(CONSOLE)


def turn_held() -> bool:
    return limiter().mutation_sequencer._released is not None


@pytest.fixture(autouse=True)
def _allow_writes(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    for name in (
        "UNIFI_WRITE_EXCEPTIONS",
        _harness_hook.STAGEL_SEND_STATE_ENV,
        _harness_hook.B15_OBSERVE_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    yield


@pytest.fixture
def slept(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The waits of the retry loop, taken instantly."""
    waits: list[float] = []

    async def sleep(delay: float) -> None:
        waits.append(delay)

    monkeypatch.setattr(client_module.asyncio, "sleep", sleep)
    return waits


# --- Stage 1: pre-flight ---


@pytest.mark.parametrize("path", ["/v1/../hosts", "/v1/%2e%2e/hosts", "https://evil.example/x"])
def test_preflight_refuses_an_unsafe_path(path: str) -> None:
    with pytest.raises(ValueError, match="Unsafe API path"):
        preflight(Upstream().client, "GET", path)


def test_preflight_plans_a_read_with_retries_and_a_write_without() -> None:
    client = Upstream().client
    read = preflight(client, "get", CLASSIC)
    assert isinstance(read, _RequestPlan)
    assert (read.verb, read.is_write, read.max_retries, read.outcome_hint) == ("GET", False, 5, "")
    assert preflight(client, "GET", CLASSIC, max_retries=2).max_retries == 2
    write = preflight(client, "POST", CLASSIC, json={"name": "a"}, max_retries=4)
    assert (write.is_write, write.max_retries) == (True, 0)
    assert "outcome unknown" in write.outcome_hint


def test_preflight_settles_the_write_body(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    client = Upstream().client
    body = {"name": "a", "_added": 1, "x_password": REDACTION_MASK}
    assert preflight(client, "PUT", CLASSIC, json=body).json == {"name": "a"}
    relayed = preflight(client, "PUT", CLASSIC, json={"name": "a", "_k": 1}, strip_additive=False)
    assert relayed.json == {"name": "a", "_k": 1}


def test_preflight_refuses_a_body_of_only_masked_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    with pytest.raises(ValueError, match="redaction mask"):
        preflight(Upstream().client, "PUT", CLASSIC, json={"x_password": REDACTION_MASK})


@pytest.mark.parametrize("policy", ["dry-run", "deny"])
async def test_preflight_write_policy_sends_nothing(
    policy: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    upstream = Upstream()
    if policy == "deny":
        with pytest.raises(ReadOnlyModeError):
            preflight(upstream.client, "PUT", CLASSIC, json={"name": "a"})
        with pytest.raises(ReadOnlyModeError):
            await upstream.client.put(CLASSIC, json={"name": "a"})
    else:
        preview = preflight(upstream.client, "PUT", CLASSIC, json={"name": "a"})
        assert isinstance(preview, httpx.Response)
        assert await upstream.client.put(CLASSIC, json={"name": "a"}) == preview.json()
    assert isinstance(preflight(upstream.client, "GET", CLASSIC), _RequestPlan)
    assert upstream.requests == []


# --- Stage 2: admission ---


async def test_admission_waits_for_console_budget_before_it_sends() -> None:
    now, waits = [1000.0], []

    async def sleep(delay: float) -> None:
        waits.append(delay)
        now[0] += delay

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)
    upstream = Upstream(connector_max_rpm=1)
    await upstream.client.put(CLASSIC, json={"n": 1})
    assert waits == []
    await upstream.client.put(CLASSIC, json={"n": 2})
    assert sum(waits) == pytest.approx(60.0, abs=1.0)
    assert upstream.methods == ["PUT", "PUT"]


async def test_admission_returns_the_place_of_an_attempt_that_never_left() -> None:
    upstream = Upstream(httpx.ConnectError("refused"), connector_max_rpm=1)
    for _ in range(3):
        with pytest.raises(UniFiConnectionError) as caught:
            await upstream.client.get(CLASSIC)
        assert caught.value.request_sent is False
    assert limiter().admission_wait(write=False) == 0.0


async def test_a_stale_reservation_is_refused_before_handoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    upstream = Upstream()
    client = upstream.client
    with pacing.ExitStack() as lease:
        state = await client._open_request(preflight(client, "GET", CLASSIC), lease)
        attempt = _SendAttempt(
            state=state,
            record=_SendRecord(),
            evidence=None,
            shared_state=None,
            writer_admitted=lambda: None,
            waited=0.0,
            observation_id="t",
        )
        attempt.reserve()
        attempt.require_fresh_slot()
        monkeypatch.setattr(pacing.Reservation, "still_admitted", lambda _reservation: False)
        with pytest.raises(_SendAdmissionChanged, match="Send admission changed"):
            attempt.require_fresh_slot()
    assert upstream.requests == []


@pytest.mark.parametrize("failure", ["conflict", "no-read"])
async def test_a_failed_pre_send_check_sends_no_write(failure: str) -> None:
    upstream = Upstream()

    async def check() -> None:
        if failure == "conflict":
            await upstream.client.get(CLASSIC)
            raise ValueError("the record changed after it was read")

    message = "record changed" if failure == "conflict" else "no successful console read"
    with pytest.raises(WriteNotSentError, match=message):
        await upstream.client.put(CLASSIC, json={"n": 1}, before_send=check)
    assert "PUT" not in upstream.methods
    assert limiter().mutation_evidence() == (0, False, False)
    assert not turn_held()


async def test_a_baseline_skips_the_check_until_another_write_supersedes_it() -> None:
    upstream, checks = Upstream(), []

    async def check() -> None:
        checks.append(1)
        await upstream.client.get(CLASSIC)

    with pacing.ExitStack() as lease:
        version = upstream.client.mutation_version(CLASSIC, lease)
        for expected in (0, 1):
            await upstream.client.put(
                CLASSIC, json={"n": 1}, before_send=check, baseline_version=version
            )
            assert len(checks) == expected
    assert upstream.methods == ["PUT", "GET", "PUT"]


async def test_a_pre_send_check_needs_a_connector_write() -> None:
    upstream = Upstream()
    for method, path in (("GET", CLASSIC), ("POST", SITE_MANAGER)):
        with pytest.raises(ValueError, match="requires a connector write"):
            await upstream.client.request(method, path, before_send=AsyncMock())
    assert upstream.requests == []


async def test_the_send_authority_is_charged_only_when_set(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    upstream = Upstream()
    slots: list[str] = []
    acquire = _stagel.acquire_stagel_send_slot

    async def counted(path: Any, **options: Any) -> Any:
        slots.append(str(path))
        return await acquire(path, **options)

    monkeypatch.setattr(_stagel, "acquire_stagel_send_slot", counted)
    await upstream.client.get(CLASSIC)
    assert slots == []
    monkeypatch.setenv(_harness_hook.STAGEL_SEND_STATE_ENV, str(state))
    await upstream.client.get(CLASSIC)
    assert slots == [str(state)]
    assert upstream.methods == ["GET", "GET"]


async def test_an_empty_send_state_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_harness_hook.STAGEL_SEND_STATE_ENV, "")
    upstream = Upstream()
    with pytest.raises(ValueError, match="must name a state file"):
        await upstream.client.get(CLASSIC)
    assert upstream.requests == []


@pytest.mark.parametrize(
    ("answer", "uncertain"),
    [
        (httpx.Response(200, json={}), False),
        (httpx.Response(400, json={}), False),
        (httpx.Response(504), True),
        (httpx.ReadError("reset"), True),
        (httpx.ConnectError("refused"), False),
    ],
)
async def test_every_ending_settles_the_console_write(
    answer: Answer, uncertain: bool, caplog: pytest.LogCaptureFixture
) -> None:
    upstream = Upstream(answer)
    with caplog.at_level("WARNING", logger="unifi_fabric.client"):
        try:
            await upstream.client.put(CLASSIC, json={"n": 1})
        except UniFiConnectionError as exc:
            assert ("outcome unknown" in str(exc)) is uncertain
    _, pending, unreconciled = limiter().mutation_evidence()
    assert (pending, unreconciled) == (False, False)
    assert not turn_held()
    assert ("write outcome unknown" in caplog.text) is uncertain


# --- Stage 3: send, decode and normalize one attempt ---


@pytest.mark.parametrize("method", ["GET", "PUT"])
async def test_a_response_past_the_size_limit_is_refused(
    method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client_module, "MAX_RESPONSE_BYTES", 64)
    upstream = Upstream(httpx.Response(200, content=b"x" * 65))
    with pytest.raises(UniFiConnectionError, match="exceeds 64 bytes") as caught:
        await upstream.client.request(method, CLASSIC, json={"n": 1} if method == "PUT" else None)
    assert (caught.value.status, caught.value.request_sent) == (200, True)
    assert ("outcome unknown" in str(caught.value)) is (method == "PUT")


async def test_undeclared_gzip_is_bounded_and_read_as_text(monkeypatch: pytest.MonkeyPatch) -> None:
    upstream = Upstream(
        httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=gzip.compress(b'{"data": [1]}'),
        )
    )
    assert await upstream.client.get(SITE_MANAGER) == {"data": [1]}
    raw = await upstream.client.request("GET", SITE_MANAGER, raw_binary=True)
    assert raw.content[:2] == b"\x1f\x8b"
    monkeypatch.setattr(client_module, "MAX_UNDECLARED_GZIP_BYTES", 4)
    with pytest.raises(UniFiConnectionError, match="inflates past 4 bytes"):
        await upstream.client.get(SITE_MANAGER)


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(400, text=f"bad key {KEY}"),
        httpx.Response(302, headers={"location": f"https://x.example/?k={KEY}"}),
        httpx.Response(429, text=f"slow down {KEY}"),
        httpx.ConnectError(f"illegal header {KEY}"),
        httpx.ReadTimeout(f"timed out {KEY}"),
    ],
    ids=["http", "redirect", "rate-limit", "connect", "timeout"],
)
async def test_no_failure_carries_the_key(answer: Answer) -> None:
    upstream = Upstream(answer)
    with pytest.raises((UniFiConnectionError, RateLimitError)) as caught:
        await upstream.client.request("GET", f"{SITE_MANAGER}/{KEY}", max_retries=0)
    assert KEY not in "".join(traceback.format_exception(caught.value))
    if isinstance(answer, httpx.HTTPError):
        assert caught.value.__suppress_context__ is True
        assert caught.value.__cause__ is None


async def test_an_echoed_key_is_masked_in_a_success() -> None:
    upstream = Upstream(httpx.Response(200, headers={"x-echo": KEY}, json={"echo": KEY}))
    resp = await upstream.client.request("GET", SITE_MANAGER)
    assert KEY not in resp.text
    assert KEY not in resp.headers["x-echo"]


async def test_response_secrets_are_bound_before_the_response_is_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bound: list[tuple[str, str, bytes, int]] = []

    def bind(method: str, path: str, content: bytes, _headers: Any, *, status_code: int) -> None:
        bound.append((method, path, content, status_code))

    monkeypatch.setattr(client_module.route_secrets, "bind_response", bind)
    with pytest.raises(UniFiHTTPError):
        await Upstream(httpx.Response(404, text="gone")).client.get(SITE_MANAGER)
    assert bound == [("GET", SITE_MANAGER, b"gone", 404)]


@pytest.mark.parametrize(
    ("path", "answer", "error", "message"),
    [
        (SITE_MANAGER, httpx.Response(302), UniFiHTTPError, "HTTP 302 redirect from GET"),
        (SITE_MANAGER, httpx.Response(500, text="boom"), UniFiHTTPError, "HTTP 500 .*boom"),
        (
            CLASSIC,
            httpx.Response(200, json={"meta": {"rc": "error", "msg": "api.err.X"}, "data": []}),
            ClassicApiError,
            "Classic API error from GET .*api.err.X",
        ),
        (
            V2,
            httpx.Response(200, json={"error": {"code": 400, "message": "refused"}}),
            UpstreamErrorBodyError,
            "Upstream error body from GET .*refused",
        ),
    ],
    ids=["redirect", "http", "classic-rc", "v2-error"],
)
async def test_upstream_errors_are_raised_or_returned(
    path: str, answer: httpx.Response, error: type[Exception], message: str
) -> None:
    upstream = Upstream(answer)
    with pytest.raises(error, match=message):
        await upstream.client.get(path)
    returned = await upstream.client.request("GET", path, raise_on_error=False)
    assert returned.status_code == answer.status_code


async def test_a_write_is_audited_once_per_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes: list[tuple[str, Any]] = []
    upstream = Upstream(httpx.Response(200, json={}), httpx.Response(409), httpx.ReadError("reset"))
    monkeypatch.setattr(
        upstream.client,
        "_audit_write",
        lambda _method, _path, outcome, status, **_extra: outcomes.append((outcome, status)),
    )
    await upstream.client.put(CLASSIC, json={"n": 1})
    for _ in range(2):
        with pytest.raises(UniFiConnectionError):
            await upstream.client.put(CLASSIC, json={"n": 1})
    assert [status for _outcome, status in outcomes] == [200, 409, None]
    assert [outcome for outcome, _status in outcomes][::2] == ["success", "error"]


# --- Stage 4: orchestration and retry ---


async def test_a_read_waits_out_retry_after_then_succeeds(slept: list[float]) -> None:
    upstream = Upstream(
        httpx.Response(429, headers={"retry-after": "7"}), httpx.Response(200, json={"data": []})
    )
    assert await upstream.client.get(SITE_MANAGER) == {"data": []}
    assert slept == [7.0]
    assert upstream.methods == ["GET", "GET"]


async def test_a_read_backs_off_and_then_reports_the_last_429(slept: list[float]) -> None:
    upstream = Upstream(httpx.Response(429, text="throttled"))
    with pytest.raises(RateLimitError, match="after 3 attempts.*throttled"):
        await upstream.client.request("GET", SITE_MANAGER, max_retries=2)
    assert len(upstream.requests) == 3
    assert 1 <= slept[0] <= 2 <= slept[1] <= 4


async def test_a_retry_after_past_the_ceiling_is_reported_not_slept(slept: list[float]) -> None:
    upstream = Upstream(httpx.Response(429, headers={"retry-after": "3600"}))
    with pytest.raises(RateLimitError, match="retry after it"):
        await upstream.client.get(SITE_MANAGER)
    assert (slept, len(upstream.requests)) == ([], 1)


@pytest.mark.parametrize("path", [SITE_MANAGER, CLASSIC])
async def test_a_write_is_never_retried(path: str, slept: list[float]) -> None:
    upstream = Upstream(httpx.Response(429, headers={"retry-after": "1"}))
    with pytest.raises(RateLimitError):
        await upstream.client.request("POST", path, json={"n": 1}, max_retries=5)
    assert (slept, upstream.methods) == ([], ["POST"])


async def test_a_refused_key_falls_back_to_the_next_and_checks_again() -> None:
    keys = [APIKeyConfig(key=f"stage-key-{n}-0000000000", label=f"k{n}") for n in (1, 2)]
    upstream = Upstream(
        httpx.Response(403, json={}),
        httpx.Response(200, json={"data": []}),
        api_keys=keys,
    )
    used: list[str] = []

    async def get_client(key: APIKeyConfig) -> httpx.AsyncClient:
        used.append(key.label)
        return upstream.http

    async def check() -> None:
        await upstream.client.get(CLASSIC, key=keys[1])

    upstream.client._get_client = get_client  # type: ignore[method-assign]
    owners = [HostOwner(key=key, record={}) for key in keys]
    upstream.client.console_keys.remember_owners(CONSOLE, owners, keys)
    with pacing.ExitStack() as lease:
        version = upstream.client.mutation_version(CLASSIC, lease)
        answer = await upstream.client.put(
            CLASSIC, json={"n": 1}, key=keys[0], before_send=check, baseline_version=version
        )
    assert answer == {"data": []}
    # The refused write counts as settled, so the second key validates before it sends.
    assert upstream.methods == ["PUT", "GET", "PUT"]
    assert (used[0], used[-1]) == ("k1", "k2")


async def test_cancelling_a_sent_write_releases_everything() -> None:
    reached = asyncio.Event()

    async def hang(_request: httpx.Request) -> httpx.Response:
        reached.set()
        await asyncio.Event().wait()
        raise AssertionError("cancelled above")

    upstream = Upstream(hang, httpx.Response(200, json={}))
    write = asyncio.create_task(upstream.client.put(CLASSIC, json={"n": 1}))
    await reached.wait()
    assert turn_held()
    write.cancel()
    with pytest.raises(asyncio.CancelledError):
        await write
    assert not turn_held()
    assert limiter().mutation_evidence()[1] is False
    assert await upstream.client.put(CLASSIC, json={"n": 2}) == {}


# --- The optional harness hooks ---


def test_the_package_and_a_request_import_no_harness() -> None:
    script = """
import asyncio, sys
from unittest.mock import AsyncMock
import httpx
import unifi_fabric.server
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
client = UniFiClient(Settings(api_key="k" * 24))
client._get_client = AsyncMock(return_value=httpx.AsyncClient(base_url="https://api.ui.com",
    transport=httpx.MockTransport(lambda request: httpx.Response(200, json={}))))
assert asyncio.run(client.get("/v1/sites")) == {}
print([n for n in sys.modules if n.startswith("tools") or n.endswith(("_stagel", "_b15_handoff"))])
"""
    done = subprocess.run(  # noqa: S603 - fixed command
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    )
    assert done.stdout.strip() == "[]"


@pytest.fixture
def no_harness(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    """The hook as an installed package sees it: no checkout, nothing imported yet."""
    monkeypatch.setattr(_harness_hook, "_CHECKOUT", tmp_path)
    for name in ("_stagel", "_b15_handoff"):
        monkeypatch.delitem(sys.modules, f"tools.harness.{name}", raising=False)


@pytest.mark.usefixtures("no_harness")
@pytest.mark.parametrize("method", ["GET", "PUT"])
async def test_a_send_state_without_the_harness_sends_nothing(
    method: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv(_harness_hook.STAGEL_SEND_STATE_ENV, str(tmp_path / "state.json"))
    upstream = Upstream()
    with pytest.raises(ValueError, match="UNIFI_STAGEL_SEND_STATE needs .* source checkout"):
        await upstream.client.request(method, CLASSIC, json={"n": 1} if method == "PUT" else None)
    assert upstream.requests == []
    assert not turn_held()


@pytest.mark.usefixtures("no_harness")
async def test_a_guarded_write_without_the_harness_is_refused_before_its_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv(_harness_hook.STAGEL_SEND_STATE_ENV, str(tmp_path / "state.json"))
    upstream, before_send = Upstream(), AsyncMock()
    with pytest.raises(WriteNotSentError, match="STATE needs .* source checkout") as refused:
        await upstream.client.request("PUT", CLASSIC, json={"n": 1}, before_send=before_send)
    assert isinstance(refused.value.__cause__, _harness_hook.HarnessUnavailableError)
    before_send.assert_not_awaited()
    assert upstream.requests == []
    assert not turn_held()


@pytest.mark.usefixtures("no_harness")
def test_the_observer_without_the_harness_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_harness_hook.B15_OBSERVE_ENV, "1")
    with pytest.raises(_harness_hook.HarnessUnavailableError, match="OBSERVE_HANDOFF needs"):
        client_module._keepalive_client_type()
    _harness_hook.note_policy_audit_loss()  # no observer to tell, so never an error


def test_a_harness_that_cannot_be_imported_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    module = tmp_path / "tools" / "harness" / "_missing.py"
    module.parent.mkdir(parents=True)
    module.touch()
    monkeypatch.setattr(_harness_hook, "_CHECKOUT", tmp_path)
    monkeypatch.setattr(sys, "path", [*sys.path])
    with pytest.raises(_harness_hook.HarnessUnavailableError, match="SETTING needs"):
        _harness_hook._load(
            "_missing", "SETTING", lambda: importlib.import_module("tools.harness._missing")
        )


def test_the_client_type_follows_the_observer(monkeypatch: pytest.MonkeyPatch) -> None:
    assert client_module._keepalive_client_type() is client_module._KeepaliveAsyncClient
    monkeypatch.setenv(_harness_hook.B15_OBSERVE_ENV, "1")
    observed = client_module._keepalive_client_type()
    assert issubclass(observed, _b15_handoff.ObservedClient)
    assert issubclass(observed, client_module._KeepaliveTransportMixin)
    monkeypatch.delenv(_harness_hook.B15_OBSERVE_ENV)

    class Patched(httpx.AsyncClient):
        pass

    monkeypatch.setattr(httpx, "AsyncClient", Patched)
    assert client_module._keepalive_client_type() is Patched
