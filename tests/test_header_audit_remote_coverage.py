"""Focused unit tests for header credentials and remote audit sink edge paths."""

from __future__ import annotations

import asyncio
import threading
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest
from fastmcp.exceptions import ToolError

from unifi_fabric import audit_remote as ar
from unifi_fabric import header_credentials as hc
from unifi_fabric.config import APIKeyConfig
from unifi_fabric.header_credentials import CredentialHandle, RequestContext


def _make_request_context(
    handles: tuple[CredentialHandle, ...], req_id: str = "req-1"
) -> RequestContext:
    return RequestContext(
        present_arguments=frozenset(),
        credentials=handles,
        credentials_by_label=MappingProxyType({h.label: h for h in handles}),
        selected_credential=None,
        effective_policy=hc.baseline_policy(),
        request_id=req_id,
        ignored_loosening=(),
    )


# --------------------------------------------------------------------------- header_credentials.py


def test_is_header_mode_returns_false_on_invalid_env() -> None:
    assert hc.is_header_mode({"UNIFI_KEY_MODE": "invalid-mode"}) is False


def test_credential_transport_and_active_request_error_paths() -> None:
    cfg1 = APIKeyConfig(key="test-key-alpha", label="alpha")
    cfg2 = APIKeyConfig(key="test-key-beta", label="beta")
    transport, handles = hc.CredentialTransport.from_configs([cfg1, cfg2])

    foreign = CredentialHandle(label="other", key_fingerprint="0" * 8)
    with pytest.raises(ValueError, match="does not belong to this request"):
        transport.key_config(foreign)

    ctx = _make_request_context(handles)
    active = hc.ActiveRequest(context=ctx, transport=transport, header_mode=True)
    with pytest.raises(ValueError, match="needs exactly one credential"):
        active.handle_for_config(None)


def test_baseline_policy_and_effective_policy_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hc, "_policy_provider", None)
    policy = hc.effective_policy()
    assert policy.write_policy == "allow"
    assert policy.exclusions == frozenset()


def test_hostless_selection_and_children_for_require_active_context() -> None:
    assert hc.current_request_context() is None
    with pytest.raises(RuntimeError, match="no active request context"):
        hc.hostless_selection("list_hosts", frozenset({"list_hosts"}))
    with pytest.raises(RuntimeError, match="no active request context"):
        hc.children_for({}, ())


@pytest.mark.asyncio
async def test_await_and_close_all_swallow_exceptions() -> None:
    async def _failing() -> None:
        raise RuntimeError("close failure")

    await hc._await(_failing())

    class _BadClient:
        async def aclose(self) -> None:
            raise RuntimeError("boom")

    await hc._close_all([_BadClient()])


def test_credential_cache_sync_eviction_outside_event_loop() -> None:
    closed: list[str] = []

    class _Client:
        def __init__(self, name: str) -> None:
            self.name = name

        async def aclose(self) -> None:
            closed.append(self.name)
            if self.name == "fail":
                raise RuntimeError("close boom")

    cache = hc.CredentialCache(maxsize=1)
    k1 = APIKeyConfig(key="sync-key-1", label="k1")
    k2 = APIKeyConfig(key="sync-key-2", label="k2")

    # Outside any running asyncio loop, evicting k1 queues its aclose() coroutine in _closing.
    c1 = cache.client(k1, "src", lambda _k: _Client("fail"))
    assert c1.name == "fail"
    c2 = cache.client(k2, "src", lambda _k: _Client("ok"))
    assert c2.name == "ok"
    assert len(cache._closing) == 1

    # Draining aclose() runs queued _closing awaitables and swallows close errors.
    asyncio.run(cache.aclose())
    assert closed == ["fail", "ok"]


@pytest.mark.asyncio
async def test_credential_cache_lease_saturation_and_double_close() -> None:
    closed: list[str] = []

    class _Client:
        def __init__(self, label: str) -> None:
            self.label = label

        async def aclose(self) -> None:
            closed.append(self.label)

    cache = hc.CredentialCache(maxsize=1)
    k1 = APIKeyConfig(key="lease-key-1", label="k1")
    k2 = APIKeyConfig(key="lease-key-2", label="k2")
    id1 = (k1.label, hc.full_key_digest(k1.key))

    async with cache.lease([id1]):
        cache.client(k1, "src", lambda _k: _Client("k1"))
        # Pinned lease slot: requesting a second identity raises CredentialCacheSaturated.
        with pytest.raises(hc.CredentialCacheSaturated):
            cache.client(k2, "src", lambda _k: _Client("k2"))

    # Calling _close_entry on an already-closed entry is a no-op.
    entry = cache._entries[id1]
    await cache._close_entry(entry)
    await cache._close_entry(entry)
    assert closed == ["k1"]
    await cache.aclose()


@pytest.mark.asyncio
async def test_header_credential_middleware_swallows_refusal_audit_errors() -> None:
    async def _failing_refusal(_ctx: Any, _code: str) -> None:
        raise RuntimeError("audit hook failed")

    mw = hc.HeaderCredentialMiddleware(
        environment_configs=lambda: [],
        headers=lambda _name: None,
        header_mode=lambda: True,
        on_refusal=_failing_refusal,
    )

    # Top-level PreDispatchRefusal (missing X-UniFi-Api-Key in header mode) still raises ToolError.
    top_ctx = SimpleNamespace(message=SimpleNamespace(name="list_hosts", arguments={}))
    with pytest.raises(ToolError):
        await mw.on_call_tool(top_ctx, lambda _c: None)  # type: ignore[arg-type]

    # Nested call with key_label in header mode swallows _on_refusal error and raises ToolError.
    transport, handles = hc.CredentialTransport.from_pairs([("default", "nested-test-key")])
    req_ctx = _make_request_context(handles, req_id="req-nested")
    nested_ctx = SimpleNamespace(
        message=SimpleNamespace(name="list_hosts", arguments={"key_label": "default"})
    )
    with hc.bind_request(req_ctx, transport, header_mode=True), pytest.raises(ToolError):
        await mw.on_call_tool(nested_ctx, lambda _c: None)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- audit_remote.py


def test_audit_remote_url_endpoint_and_config_validation() -> None:
    with pytest.raises(ar.RemoteConfigError, match="spaces or control characters"):
        ar.check_url("https://collector.example.test/audit ", plaintext=False, tls_files=False)

    assert ar.endpoint("https://[::1]/audit") == "https://[::1]:443"
    assert ar.endpoint("http://[::1]:8080/audit") == "http://[::1]:8080"

    with pytest.raises(ar.RemoteConfigError, match="BATCH_MAX_RECORDS must be a positive integer"):
        ar.RemoteConfig(url="https://collector.example.test/audit", batch_max_records=0)

    with pytest.raises(
        ar.RemoteConfigError, match="RETRY_BACKOFF_SECONDS must be a positive number"
    ):
        ar.RemoteConfig(url="https://collector.example.test/audit", backoff=0.0)


def test_remote_sender_unserializable_oversized_rejected_and_drop_materialization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = ar.RemoteConfig(
        url="http://127.0.0.1:9999/audit",
        plaintext=True,
        max_attempts=1,
        backoff=0.01,
        batch_max_records=10,
        batch_max_bytes=ar.MIN_BATCH_BYTES,
        buffer_max_records=10,
        buffer_max_bytes=ar.MIN_BATCH_BYTES,
    )
    sender = ar.RemoteSender(cfg, sleep=lambda _s: None)

    # emit with unserializable object records an unserializable drop.
    sender.emit({"event": "x", "bad": object()})
    # emit_line with invalid JSON and non-dict JSON both record unserializable drops.
    sender.emit_line("{not-json")
    sender.emit_line("[1, 2, 3]")
    assert sender._pending["unserializable"].count == 3

    # Record exceeding batch_max_bytes records record_too_large drop.
    sender.emit({"event": "big", "pad": "a" * ar.MIN_BATCH_BYTES})
    assert sender._pending["record_too_large"].count == 1

    # Materialized drop over both buffer_max_bytes and batch_max_bytes breaks after first drop.
    tiny_cfg = ar.RemoteConfig(
        url="http://127.0.0.1:9999/audit",
        plaintext=True,
        max_attempts=1,
        backoff=0.01,
        batch_max_records=10,
        batch_max_bytes=ar.MIN_BATCH_BYTES,
        buffer_max_records=10,
        buffer_max_bytes=1,
    )
    object.__setattr__(tiny_cfg, "batch_max_bytes", 1)
    tiny_sender = ar.RemoteSender(tiny_cfg, sleep=lambda _s: None)
    tiny_sender.emit({"bad": object()})
    tiny_sender.emit({"pad": "a" * ar.MIN_BATCH_BYTES})
    with tiny_sender._lock:
        tiny_sender._materialize_drops_locked()
        assert len(tiny_sender._buf) == 1
        assert len(tiny_sender._pending) == 1

    # Non-retryable 400 response returns "rejected" from _deliver_batch, then a 200 recovers.
    responses = iter([400, 200, 200])
    sender2 = ar.RemoteSender(cfg, sleep=lambda _s: None)
    monkeypatch.setattr(sender2, "_post", lambda _batch_id, _batch: next(responses))
    sender2.emit({"event": "first"})
    assert sender2.pump() is False
    assert sender2.failing is True

    sender2.emit({"event": "second"})
    assert sender2.pump(max_batches=1) is True
    assert sender2.pump() is True
    assert sender2.failing is False


def test_remote_sink_worker_survives_unexpected_pump_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = ar.RemoteConfig(
        url="http://127.0.0.1:9999/audit",
        plaintext=True,
        flush_interval=0.01,
    )
    pumped = threading.Event()
    calls = 0

    def _pace(_interval: float) -> None:
        nonlocal calls
        calls += 1
        if calls > 1:
            sink._stop.set()

    sink = ar.RemoteSink(cfg, start=False, pace=_pace)

    def _boom() -> bool:
        pumped.set()
        raise RuntimeError("unexpected delivery bug")

    monkeypatch.setattr(sink.sender, "pump", _boom)
    sink._run()
    assert pumped.is_set()
