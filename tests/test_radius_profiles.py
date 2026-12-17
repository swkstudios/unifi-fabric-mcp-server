"""RADIUS profile update and delete: registration, id resolution before the write, dry run.

Hermetic: the in-process upstream serves synthetic Classic ``rest/radiusprofile`` records;
nothing contacts a controller. The shared record-CRUD core is covered in test_site_config*;
this file proves the two tools of ``families/vpn/radius_profiles.py`` through the real server.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from fastmcp.exceptions import ToolError

from tests import test_cross_tool_invariants as cti
from tests import upstream_harness as uh
from unifi_fabric import server
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.redaction import MASKED_FIELDS_KEY, REDACTION_MASK, _make_redacting_fn
from unifi_fabric.shared_shapes import _site_config_shared as shared

_call = cti._call
WRITE_TOOLS = {"update_radius_profile", "delete_radius_profile"}
BASE = {"host": uh.HOST, "site": uh.SITE, "profile_id": uh.ARG_HEX}
EXTRA = {
    "update_radius_profile": {"profile": {"name": "probe-renamed"}},
    "delete_radius_profile": {},
}


def _writes(up: uh.FakeUpstream) -> list[Any]:
    return [s for s in up.served if s.method != "GET" and not s.resolution]


def _args(name: str, **changes: Any) -> dict[str, Any]:
    return {**BASE, **EXTRA[name], **changes}


async def test_both_tools_are_registered_writes_with_documented_ids() -> None:
    tools = {tool.name: tool for tool in await server.mcp.list_tools()}
    assert WRITE_TOOLS <= set(tools)
    for name in sorted(WRITE_TOOLS):
        tool = tools[name]
        assert tool.annotations is not None and tool.annotations.read_only_hint is False, name
        assert {"host", "site", "profile_id"} <= set(tool.parameters["required"]), name
        description = tool.description or ""
        assert "list_radius_profiles" in description, name
        assert "dry-run policy" in description, name
    assert "Consequence" in (tools["delete_radius_profile"].description or "")


async def test_update_resolves_the_id_in_the_list_then_puts_the_classic_record(monkeypatch) -> None:
    up = uh.FakeUpstream()
    await _call(monkeypatch, "update_radius_profile", up, _args("update_radius_profile"))
    writes = _writes(up)
    assert [w.method for w in writes] == ["PUT"], writes
    assert "/rest/radiusprofile/" in writes[0].path
    assert (writes[0].sent_json or {}).get("name") == "probe-renamed"
    # the list read that resolved the id came first
    assert any(s.method == "GET" and s.path.endswith("/rest/radiusprofile") for s in up.served)


async def test_delete_resolves_the_id_in_the_list_then_deletes_the_classic_record(
    monkeypatch,
) -> None:
    up = uh.FakeUpstream()
    result = await _call(monkeypatch, "delete_radius_profile", up, _args("delete_radius_profile"))
    writes = _writes(up)
    assert [w.method for w in writes] == ["DELETE"], writes
    assert "/rest/radiusprofile/" in writes[0].path
    assert json.dumps(result.structured_content or result.content, default=str)


@pytest.mark.parametrize("name", sorted(WRITE_TOOLS))
async def test_an_unknown_id_sends_no_write_and_lists_the_valid_ids(monkeypatch, name) -> None:
    up = uh.FakeUpstream()
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, _args(name, profile_id="0000000000000000000000ff"))
    assert _writes(up) == []
    message = str(exc.value)
    assert "0000000000000000000000ff" in message
    assert uh.ARG_HEX in message  # the valid ids are listed


@pytest.mark.parametrize("name", sorted(WRITE_TOOLS))
async def test_dry_run_previews_without_writing(monkeypatch, name) -> None:
    up = uh.FakeUpstream()
    result = await _call(monkeypatch, name, up, _args(name), env={"UNIFI_WRITE_POLICY": "dry-run"})
    assert _writes(up) == []
    text = json.dumps(result.structured_content or result.content, default=str)
    assert "dry_run" in text


# ---------------------------------------------------------------------------
# update_radius_profile keeps each RADIUS server's stored secret under UNIFI_REDACT_SECRETS.
#
# A redacted read returns every ``auth_servers`` / ``acct_servers`` element with its
# ``x_secret`` as ``***REDACTED***``. The Classic PUT replaces each server list whole, so a
# caller that passes a server list back from that read must not have the secret dropped
# from each element (the list would be sent without secrets, clearing them). A masked
# ``x_secret`` in an element that matches one stored server (by ``id``/``_id``, else by all
# its non-mask fields) is sent as the stored secret; an element that matches no single
# stored server is refused before any write, naming the path (the documented restoration
# rule, docs/CONFIGURATION.md). Nothing the caller sees carries a stored secret.


HOST_ID = "host-1"
PROFILE_ID = "65f1c0ffee0123456789abcd"
AUTH_SECRET = "-".join(("synthetic", "radius", "auth", "secret", "0001"))
ACCT_SECRET = "-".join(("synthetic", "radius", "acct", "secret", "0002"))
COLLECTION = f"/v1/connector/consoles/{HOST_ID}/proxy/network/api/s/default/rest/radiusprofile"
STORED = {
    "_id": PROFILE_ID,
    "name": "corp-radius",
    "interim_update_enabled": False,
    "auth_servers": [{"ip": "192.0.2.10", "port": 1812, "x_secret": AUTH_SECRET}],
    "acct_servers": [{"ip": "192.0.2.10", "port": 1813, "x_secret": ACCT_SECRET}],
}


class Upstream:
    """Serves the stored profile list and records every write body."""

    def __init__(self) -> None:
        self.writes: list[tuple[str, str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            assert request.url.path == COLLECTION
            return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [dict(STORED)]})
        body = json.loads(request.content) if request.content else None
        self.writes.append((request.method, request.url.path, body))
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{**STORED, **body}]})


@pytest.fixture
def _resolved_site(monkeypatch: pytest.MonkeyPatch) -> None:
    async def site(_registry: Any, _host: str, _site: str) -> tuple[None, str, str]:
        return None, HOST_ID, "default"

    monkeypatch.setattr(shared, "resolve_site_slug", site)


async def _update(profile: dict[str, Any], *, redact: bool) -> tuple[Upstream, Any]:
    upstream = Upstream()
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url, transport=httpx.MockTransport(upstream)
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    client._get_client = get_client  # type: ignore[method-assign]

    async def tool() -> Any:
        # The update_radius_profile tool body (families/vpn/registrar.py).
        return await shared._update_config_record(
            client, None, "h", "Default", shared.RADIUS_PROFILES, PROFILE_ID, "profile_id", profile
        )

    try:
        result: Any = await _make_redacting_fn(tool, lambda: redact)()
    except ValueError as exc:
        result = exc
    finally:
        await client.close()
        await http.aclose()
    return upstream, result


def _passed_back(**changes: Any) -> dict[str, Any]:
    """The servers as a redacted read returns them, plus ``changes``."""
    return {
        "auth_servers": [{"ip": "192.0.2.10", "port": 1812, "x_secret": REDACTION_MASK}],
        "acct_servers": [{"ip": "192.0.2.10", "port": 1813, "x_secret": REDACTION_MASK}],
        **changes,
    }


@pytest.mark.usefixtures("_resolved_site")
async def test_masked_server_secrets_passed_back_are_sent_as_stored() -> None:
    upstream, result = await _update(_passed_back(interim_update_enabled=True), redact=True)
    assert not isinstance(result, Exception), result
    (write,) = upstream.writes
    assert write[0] == "PUT" and write[1] == f"{COLLECTION}/{PROFILE_ID}"
    assert write[2] == {
        "interim_update_enabled": True,
        "auth_servers": [{"ip": "192.0.2.10", "port": 1812, "x_secret": AUTH_SECRET}],
        "acct_servers": [{"ip": "192.0.2.10", "port": 1813, "x_secret": ACCT_SECRET}],
    }
    rendered = json.dumps(result)
    # Nothing was dropped, and the caller never sees a stored secret.
    assert MASKED_FIELDS_KEY not in rendered
    assert AUTH_SECRET not in rendered and ACCT_SECRET not in rendered


@pytest.mark.usefixtures("_resolved_site")
async def test_a_new_server_beside_a_passed_back_one_keeps_the_stored_secret() -> None:
    servers = [
        {"ip": "192.0.2.10", "port": 1812, "x_secret": REDACTION_MASK},
        {"ip": "192.0.2.11", "port": 1812, "x_secret": "synthetic-new-secret"},
    ]
    upstream, result = await _update({"auth_servers": servers}, redact=True)
    assert not isinstance(result, Exception), result
    assert upstream.writes[0][2]["auth_servers"] == [
        {"ip": "192.0.2.10", "port": 1812, "x_secret": AUTH_SECRET},
        {"ip": "192.0.2.11", "port": 1812, "x_secret": "synthetic-new-secret"},
    ]


@pytest.mark.usefixtures("_resolved_site")
async def test_an_edited_masked_server_is_refused_and_nothing_is_sent() -> None:
    # Its address changed, so it matches no stored server: its secret cannot be placed.
    servers = [{"ip": "192.0.2.99", "port": 1812, "x_secret": REDACTION_MASK}]
    upstream, result = await _update({"auth_servers": servers}, redact=True)
    assert isinstance(result, ValueError)
    assert "No write was sent" in str(result) and "auth_servers[0].x_secret" in str(result)
    assert upstream.writes == []


@pytest.mark.usefixtures("_resolved_site")
async def test_a_masked_top_level_field_is_still_dropped_and_reported() -> None:
    upstream, result = await _update(
        {"interim_update_enabled": True, "x_secret": REDACTION_MASK}, redact=True
    )
    assert upstream.writes[0][2] == {"interim_update_enabled": True}
    assert result[MASKED_FIELDS_KEY] == ["x_secret"]


@pytest.mark.usefixtures("_resolved_site")
async def test_a_dry_run_preview_never_shows_the_restored_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "dry-run")
    upstream, result = await _update(_passed_back(interim_update_enabled=True), redact=True)
    assert upstream.writes == []
    rendered = json.dumps(result)
    assert '"dryRun": true' in rendered
    assert AUTH_SECRET not in rendered and ACCT_SECRET not in rendered


@pytest.mark.usefixtures("_resolved_site")
async def test_with_redaction_off_the_mask_is_a_literal_value() -> None:
    upstream, _result = await _update(_passed_back(), redact=False)
    assert upstream.writes[0][2] == _passed_back()
