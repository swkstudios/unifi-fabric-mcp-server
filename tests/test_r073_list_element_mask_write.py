"""Redaction masks cannot be written back as literal values when redaction is enabled."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from tests import tool_args
from tests import upstream_harness as uh
from tests._tool_catalog import tools_by_name
from unifi_fabric import server
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.redaction import (
    REDACTION_MASK,
    mask_error_text,
    write_redaction_scope,
)
from unifi_fabric.write_body import require_unmasked_fields

PATH = "/v1/connector/consoles/host-1/proxy/network/v2/api/site/default/synthetic/record"


def _block(label: str = "PRIVATE KEY") -> str:
    body = "c3ludGhldGljLWtleS1ib2R5LTAwMDE="
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


class Upstream:
    """Serves one fixed GET body and records every write body."""

    def __init__(self, read: Any) -> None:
        self.read = read
        self.writes: list[tuple[str, str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=self.read)
        body = json.loads(request.content) if request.content else None
        self.writes.append((request.method, request.url.path, body))
        return httpx.Response(200, json={"ok": True})


def _client(upstream: Upstream, *, redact: bool) -> UniFiClient:
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url, transport=httpx.MockTransport(upstream)
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    client._get_client = get_client  # type: ignore[method-assign]
    return client


@pytest.mark.parametrize("redact", [True, False])
async def test_a_redacted_split_key_block_is_never_written_back_as_masks(redact: bool) -> None:
    block = _block().splitlines()
    upstream = Upstream({"name": "record", "pem": block})
    client = _client(upstream, redact=redact)
    record = await client.get(PATH)
    if not redact:
        await client.put(PATH, json=record)
        assert upstream.writes == [("PUT", PATH, {"name": "record", "pem": block})]
        return
    assert record["pem"] == [REDACTION_MASK] * 3  # the read masked each entry
    with pytest.raises(ValueError, match="redaction mask") as caught:
        await client.put(PATH, json=record)
    text = str(caught.value)
    assert "(<key>[0], <key>[1], <key>[2])" in text, text
    assert "No request was sent." in text
    assert upstream.writes == []  # nothing reached the upstream, so no literal mask


@pytest.mark.parametrize(
    "body",
    [
        [REDACTION_MASK],
        {"pem": ["kept", REDACTION_MASK]},
        {"peers": [{"name": "one", "keys": [REDACTION_MASK]}]},
        {"nested": [["kept", REDACTION_MASK]]},
    ],
)
@pytest.mark.parametrize("method", ["PUT", "POST", "PATCH"])
async def test_a_masked_list_element_at_any_depth_is_refused_with_no_write(
    body: Any, method: str
) -> None:
    upstream = Upstream({})
    client = _client(upstream, redact=True)
    with pytest.raises(ValueError, match="redaction mask"):
        await client.request(method, PATH, json=body)
    assert upstream.writes == []


async def test_a_body_that_is_the_mask_itself_is_refused_with_no_write() -> None:
    upstream = Upstream({})
    client = _client(upstream, redact=True)
    with pytest.raises(ValueError, match="redaction mask"):
        await client.put(PATH, json=REDACTION_MASK)
    assert upstream.writes == []


@pytest.mark.parametrize("array_type", [list, tuple])
async def test_a_masked_object_field_in_an_array_is_still_dropped_and_sent(
    array_type: type,
) -> None:
    upstream = Upstream({})
    client = _client(upstream, redact=True)
    await client.put(PATH, json={"peers": array_type([{"name": "one", "psk": REDACTION_MASK}])})
    assert upstream.writes == [("PUT", PATH, {"peers": [{"name": "one"}]})]


@pytest.mark.parametrize(
    "body",
    [
        {"pem": [f"x {REDACTION_MASK} y"]},
        {"private_key": f"x {REDACTION_MASK} y"},
        {"peers": [{"name": "one", "private_key": f"x {REDACTION_MASK} y"}]},
        f"x {REDACTION_MASK} y",
    ],
)
async def test_a_string_containing_the_mask_is_refused_with_no_write(body: Any) -> None:
    upstream = Upstream({})
    client = _client(upstream, redact=True)
    with pytest.raises(ValueError, match="redaction mask"):
        await client.put(PATH, json=body)
    assert upstream.writes == []


@pytest.mark.parametrize("body", [{"pem": [REDACTION_MASK]}, {"pem": f"x {REDACTION_MASK} y"}])
async def test_a_literal_mask_is_sent_as_given_with_redaction_off(body: Any) -> None:
    upstream = Upstream({})
    client = _client(upstream, redact=False)
    await client.put(PATH, json=body)
    assert upstream.writes == [("PUT", PATH, body)]


async def test_read_then_write_refuses_the_mask_with_surrounding_text() -> None:
    upstream = Upstream({"configuration": f"before\n{_block()}\nafter"})
    client = _client(upstream, redact=True)
    record = await client.get(PATH)
    assert record == {"configuration": f"before\n{REDACTION_MASK}\nafter"}
    with pytest.raises(ValueError, match="redaction mask"):
        await client.put(PATH, json=record)
    assert upstream.writes == []


def test_paths_name_only_credential_keys_and_keep_indices() -> None:
    body = {
        "private_key": [REDACTION_MASK],
        "synthetic-planted-secret-0001": [{"x": ["kept", REDACTION_MASK]}],
    }
    with write_redaction_scope(True), pytest.raises(ValueError) as caught:
        require_unmasked_fields(body, "PUT body")
    assert "(private_key[0], <key>[0].<key>[1])" in str(caught.value)
    with write_redaction_scope(False):
        require_unmasked_fields(body, "PUT body")


def test_the_refusal_quotes_no_mask_and_survives_the_error_text_mask() -> None:
    with write_redaction_scope(True), pytest.raises(ValueError) as caught:
        require_unmasked_fields({"private_key": [REDACTION_MASK]}, "PUT body")
    text = str(caught.value)
    assert REDACTION_MASK not in text
    assert "(private_key[0])" in text
    assert mask_error_text(text) == text


async def test_the_relay_refuses_before_any_request_through_the_tool_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    name = "fabric_connector_put"
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    upstream = uh.FakeUpstream()
    uh.install(monkeypatch, upstream, tool_mode="full", redact_secrets=True)
    tool_args.prepare_upstream(name, upstream)
    args = {
        **tool_args.generated_args(tools_by_name()[name]),
        "body": {"name": "record", "pem": [REDACTION_MASK] * 3},
    }
    async with Client(server.mcp) as client:
        with pytest.raises(ToolError) as caught:
            await client.call_tool(name, args)
    text = str(caught.value)
    assert "redaction mask" in text, text
    assert "No request was sent." in text
    assert "***" not in text, text  # nothing in it was masked, scrubbed or withheld
    assert upstream.writes() == []
