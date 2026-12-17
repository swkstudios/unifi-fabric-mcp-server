"""Request accounting follows physical handoff, not admission."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from unifi_fabric import pacing, policy
from unifi_fabric.client import UniFiClient, UniFiConnectionError
from unifi_fabric.config import Settings


@pytest.fixture(autouse=True)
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


async def test_guard_refusal_before_send_is_not_counted(monkeypatch):
    physical = []
    client = make_client(monkeypatch, lambda req: physical.append(req) or httpx.Response(200))
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", "fixture")

    async def refuse(_path, **_kwargs):
        raise ValueError("guard refused")

    monkeypatch.setattr("unifi_fabric._stagel.acquire_stagel_send_slot", refuse)
    try:
        with policy.upstream_call_scope() as count:
            with pytest.raises(ValueError, match="guard refused"):
                await client.get("/v1/hosts")
            assert count[0] == len(physical) == 0
    finally:
        await client.close()


async def test_cancellation_before_send_is_not_counted(monkeypatch):
    physical = []
    client = make_client(monkeypatch, lambda req: physical.append(req) or httpx.Response(200))

    async def cancelled(_path, **_kwargs):
        raise asyncio.CancelledError

    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", "fixture")
    monkeypatch.setattr("unifi_fabric._stagel.acquire_stagel_send_slot", cancelled)
    try:
        with policy.upstream_call_scope() as count:
            with pytest.raises(asyncio.CancelledError):
                await client.get("/v1/hosts")
            assert count[0] == len(physical) == 0
    finally:
        await client.close()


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


async def test_latched_real_stagel_guard_refuses_before_send(monkeypatch, tmp_path):
    from unifi_fabric._stagel import provision_stagel_state, trip_stagel_event
    from unifi_fabric.client import StageLStoppedError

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
