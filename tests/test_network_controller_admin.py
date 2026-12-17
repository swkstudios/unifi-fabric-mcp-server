"""Network controller administration tools: routes, bodies, validation, verification.

Hermetic: the real server, client and registry run against the synthetic fake upstream
(``tests.upstream_harness``); no controller is contacted.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from tests import upstream_harness as uh
from unifi_fabric import pacing, server
from unifi_fabric._read_only_audit import derive_write_tools
from unifi_fabric.client import (
    DRY_RUN_MESSAGE,
    UNSENT_META_KEY,
    ClassicApiError,
    RateLimitError,
    ResponseShapeError,
    UniFiClient,
    UniFiConnectionError,
    UniFiHTTPError,
    UpstreamErrorBodyError,
    WriteNotSentError,
)
from unifi_fabric.config import Settings
from unifi_fabric.families.network import network_controller_admin as admin
from unifi_fabric.families.network import registrar
from unifi_fabric.families.network import registrar as network_registrar

HOST, SITE, MAC = uh.HOST, uh.SITE, uh.ARG_MAC
CLASSIC = "/proxy/network/api/s/"
V2 = "/proxy/network/v2/api/"

TOOL_NAMES = {
    "create_stored_backup",
    "cancel_controller_backup",
    "delete_controller_backup",
    "restore_controller_backup",
    "import_site_configuration",
    "send_test_email",
    "get_remote_access_turn_credentials",
    "set_cloud_access_registration",
    "refresh_sso_session",
    "link_ubiquiti_sso_account",
    "update_my_admin_profile",
    "resend_mfa_code",
    "set_controller_system_parameter",
    "generate_support_file",
    "get_support_file",
    "check_controller_firmware_update",
    "manage_firmware_cache",
    "get_latest_firmware_versions",
    "reboot_unifi_os_console",
}
READS = {"get_support_file", "get_latest_firmware_versions"}


async def _call(
    monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any], **settings: Any
) -> tuple[Any, uh.FakeUpstream]:
    up = uh.FakeUpstream()
    for field, value in settings.pop("upstream", {}).items():
        setattr(up, field, value)
    uh.install(monkeypatch, up, **settings)
    result = await server.mcp.call_tool(name, args)
    return uh.result_payload(result), up


def _main(up: uh.FakeUpstream) -> list[uh.Served]:
    return [s for s in up.served if not s.resolution]


async def test_reboot_console_posts_without_body_and_passes_response_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, up = await _call(
        monkeypatch,
        "reboot_unifi_os_console",
        {"host": HOST, "confirm": True},
    )
    (write,) = up.writes()
    assert write.method == "POST"
    assert write.path.endswith("/proxy/network/api/system/reboot")
    assert write.sent_json is None
    assert result == write.body


async def test_reboot_console_error_keeps_the_upstream_body_then_names_the_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The Network application answers this path with its own 401 (read live on a UniFi OS 6.0
    console); the upstream body comes first, unchanged, then the route hint."""
    reason = {"meta": {"rc": "error", "msg": "api.err.NoSiteContext"}, "data": []}
    with pytest.raises(Exception) as caught:
        await _call(
            monkeypatch,
            "reboot_unifi_os_console",
            {"host": HOST},
            upstream={"mode": "error", "error_status": 401, "error_body": json.dumps(reason)},
        )
    message = str(caught.value)
    body_at = message.index("api.err.NoSiteContext")
    hint_at = message.index(f"-- Hint: {admin.REBOOT_ROUTE_HINT}")
    assert "HTTP 401" in message and body_at < hint_at
    for part in ("no console reboot route", "POST /api/system/reboot", "does not relay"):
        assert part in message, part


async def test_reboot_console_dry_run_preview_carries_no_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, up = await _call(monkeypatch, "reboot_unifi_os_console", {"host": HOST}, dry_run=True)
    assert up.writes() == []
    assert result["status"] == "dry_run" and "Hint" not in json.dumps(result)


async def test_reboot_console_rejects_empty_host_before_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    up = uh.FakeUpstream()
    uh.install(monkeypatch, up)
    with pytest.raises(ToolError, match="host.*must not be empty"):
        await server.mcp.call_tool("reboot_unifi_os_console", {"host": ""})
    assert up.served == []


# (tool, arguments, method, path suffix after /proxy/network, body sent)
CLASSIC_CASES: list[tuple[str, dict[str, Any], str, dict[str, Any]]] = [
    (
        "cancel_controller_backup",
        {"backup_id": "b-1"},
        "cmd/backup",
        {"cmd": "cancel-backup", "backup_id": "b-1"},
    ),
    (
        "delete_controller_backup",
        {"filename": "a.unf", "device_id": "d-1"},
        "cmd/backup",
        {"cmd": "delete-backup", "filename": "a.unf", "device_id": "d-1"},
    ),
    (
        "restore_controller_backup",
        {"body": {"probe": 1}},
        "cmd/backup",
        {"cmd": "restore", "probe": 1},
    ),
    (
        "import_site_configuration",
        {"backup_id": "b-2", "site_desc": "Branch"},
        "cmd/backup",
        {"cmd": "import-site", "backup_id": "b-2", "site_desc": "Branch"},
    ),
    (
        "send_test_email",
        {"email": "a@example.com", "smtp_host": "smtp.example.com", "port": 587},
        "cmd/cfgmgr",
        {"cmd": "test_mail", "email": "a@example.com", "host": "smtp.example.com", "port": 587},
    ),
    (
        "get_remote_access_turn_credentials",
        {},
        "cmd/cloudaccess",
        {"cmd": "get-turn-credentials"},
    ),
    (
        "set_cloud_access_registration",
        {"action": "register", "ubic_username": "u@example.com", "poll_login": True},
        "cmd/cloudaccess",
        {"cmd": "register", "ubic_username": "u@example.com", "poll_login": True},
    ),
    (
        "set_cloud_access_registration",
        {"action": "unregister"},
        "cmd/cloudaccess",
        {"cmd": "unregister"},
    ),
    (
        "refresh_sso_session",
        {"sso_username": "u@example.com", "sso_2fa_token": "123456"},
        "cmd/productinfo/refresh-sso",
        {"cmd": "refresh-sso", "sso_username": "u@example.com", "sso_2fa_token": "123456"},
    ),
    (
        "link_ubiquiti_sso_account",
        {"command": "probe-cmd", "ubic_username": "u@example.com"},
        "self/ubic_sso",
        {"cmd": "probe-cmd", "ubic_username": "u@example.com"},
    ),
    (
        "set_controller_system_parameter",
        {"key": "debug.mgmt", "value": "warn"},
        "cmd/system",
        {"cmd": "set-param", "key": "debug.mgmt", "value": "warn"},
    ),
    (
        "check_controller_firmware_update",
        {},
        "cmd/productinfo",
        {"cmd": "check-firmware-update"},
    ),
    (
        "manage_firmware_cache",
        {"action": "remove", "device": "U7PG2", "version": "6.6.77"},
        "cmd/firmware",
        {"cmd": "remove", "device": "U7PG2", "version": "6.6.77"},
    ),
]


@pytest.mark.parametrize(("name", "args", "route", "body"), CLASSIC_CASES)
async def test_classic_command_routes_and_bodies(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    args: dict[str, Any],
    route: str,
    body: dict[str, Any],
) -> None:
    result, up = await _call(monkeypatch, name, {"host": HOST, "site": SITE, **args})
    writes = up.writes()
    assert len(writes) == 1
    assert writes[0].method == "POST"
    assert writes[0].path.endswith(f"{CLASSIC}default/{route}")
    assert writes[0].sent_json == body
    # Delete uses the shared canonical deletion result while preserving the envelope.
    if name == "delete_controller_backup":
        assert result == {
            "deleted": True,
            "message": "Backup a.unf deleted.",
            "response": writes[0].body,
        }
    else:
        assert result == writes[0].body


async def test_restore_with_filename_chooses_then_restores(monkeypatch: pytest.MonkeyPatch) -> None:
    result, up = await _call(
        monkeypatch,
        "restore_controller_backup",
        {"host": HOST, "site": SITE, "filename": "a.unf"},
    )
    sent = [s.sent_json for s in up.writes()]
    assert sent == [{"cmd": "choose-backup", "filename": "a.unf"}, {"cmd": "restore"}]
    assert result["_chooseBackup"] == up.writes()[0].body


class _FailingCommand(uh.FakeUpstream):
    """The fake upstream, except one ``cmd/backup`` command fails with ``failure``."""

    def __init__(self, command: str, failure: str) -> None:
        super().__init__()
        self.command, self.failure = command, failure
        self.commands: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/cmd/backup"):
            command = json.loads(request.content)["cmd"]
            self.commands.append(command)
            if command == self.command:
                if self.failure == "guarded-refusal":
                    raise WriteNotSentError("synthetic send refusal; no request sent")
                if self.failure == "connect":
                    raise httpx.ConnectError("synthetic connect failure", request=request)
                if self.failure == "http":
                    return httpx.Response(500, json={"message": "synthetic server error"})
                if self.failure == "rate-limit":
                    return httpx.Response(429, json={"message": "synthetic rate limit"})
                return httpx.Response(
                    200, json={"meta": {"rc": "error", "msg": "api.err.Synthetic"}, "data": []}
                )
        return super().__call__(request)


async def _restore_failure(monkeypatch: pytest.MonkeyPatch, command: str, failure: str) -> Any:
    up = _FailingCommand(command, failure)
    monkeypatch.setenv("UNIFI_TOOL_MODE", "full")
    uh.install(monkeypatch, up)
    async with Client(server.mcp, mode="legacy") as mcp:
        result = await mcp.call_tool(
            "restore_controller_backup",
            {"host": HOST, "site": SITE, "filename": "a.unf"},
            raise_on_error=False,
        )
    assert result.is_error
    return result, up


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        ("guarded-refusal", "synthetic send refusal"),
        ("connect", "synthetic connect failure"),
        ("http", "synthetic server error"),
        ("rate-limit", "synthetic rate limit"),
        ("rejected", "api.err.Synthetic"),
    ],
)
async def test_restore_failing_after_choose_backup_is_not_reported_unsent(
    monkeypatch: pytest.MonkeyPatch, failure: str, reason: str
) -> None:
    result, up = await _restore_failure(monkeypatch, "restore", failure)
    assert up.commands == ["choose-backup", "restore"]
    assert UNSENT_META_KEY not in (result.meta or {})
    text = result.content[0].text
    assert reason in text
    assert "Accepted before this failure: cmd 'choose-backup' (filename 'a.unf')" in text
    assert "failed/uncertain: cmd 'restore'" in text


async def test_unsent_choose_backup_is_reported_unsent_and_never_restores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, up = await _restore_failure(monkeypatch, "choose-backup", "guarded-refusal")
    assert up.commands == ["choose-backup"]
    assert result.meta[UNSENT_META_KEY] == "unsent"
    assert "Accepted before this failure" not in result.content[0].text


async def test_resend_mfa_code_route_and_body(monkeypatch: pytest.MonkeyPatch) -> None:
    _, up = await _call(
        monkeypatch,
        "resend_mfa_code",
        {"host": HOST, "mfa_type": "email", "mfa_id": "m-1", "body": {"mfa_cookie": "c"}},
    )
    (write,) = up.writes()
    assert write.path.endswith(f"{V2}mfa/email/m-1/send")
    assert write.sent_json == {"cmd": "resend-mfa-code", "mfa_cookie": "c"}


async def test_support_file_generation_status_and_download(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    upper = MAC.upper().replace(":", "-")
    _, up = await _call(
        monkeypatch,
        "generate_support_file",
        {"host": HOST, "site": SITE, "mac": upper, "body": {"probe": True}},
    )
    lookup, write = _main(up)
    assert lookup.path.endswith(f"{CLASSIC}default/stat/device-basic")
    assert write.path.endswith(f"{V2}site/default/support/{MAC}/generation")
    assert write.sent_json == {"probe": True}

    status, up = await _call(
        monkeypatch, "get_support_file", {"host": HOST, "site": SITE, "mac": MAC}
    )
    assert len(_main(up)) == 1  # a read: the upstream judges the MAC, no lookup
    assert _main(up)[-1].path.endswith(f"{V2}site/default/support/{MAC}")
    assert status == {"result": _main(up)[-1].body}  # a bare array, wrapped by the framework

    download, up = await _call(
        monkeypatch, "get_support_file", {"host": HOST, "site": SITE, "mac": MAC, "download": True}
    )
    served = _main(up)[-1]
    assert served.path.endswith(f"/support/{MAC}/download")
    raw = base64.b64decode(download["content_base64"])
    assert json.loads(raw) == served.body
    assert download["sizeBytes"] == len(raw)
    assert download["contentType"] == "application/json"


async def test_unknown_device_mac_fails_listing_choices_without_a_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    up = uh.FakeUpstream()
    uh.install(monkeypatch, up)
    with pytest.raises(Exception, match=r"Unknown device MAC '02:00:5e:00:00:ff'.*valid: .*aa"):
        await server.mcp.call_tool(
            "generate_support_file",
            {"host": HOST, "site": SITE, "mac": "02:00:5e:00:00:ff"},
        )
    assert up.writes() == []


async def test_update_my_admin_profile_merges_nested_leaves_and_verifies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, up = await _call(
        monkeypatch,
        "update_my_admin_profile",
        {"host": HOST, "profile": {"nested": {"flag": True}, "name": "me"}},
    )
    (write,) = up.writes()
    assert write.method == "PUT"
    assert write.path.endswith("/proxy/network/api/self")
    assert write.sent_json == {
        "nested": {"list": [1, "two", {"three": None}], "flag": True, "ratio": 1.25},
        "name": "me",
    }
    # the fake reflects top-level scalars only: the nested leaf did not read back
    assert result["_verified"] is False


async def test_get_latest_firmware_versions_reads_both_official_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, up = await _call(
        monkeypatch,
        "get_latest_firmware_versions",
        {"host": HOST, "site": SITE, "filter": "probe-filter", "time": "2026-10-01T00:00:00Z"},
    )
    integration = [s for s in _main(up) if s.path.endswith(f"/sites/{uh.SITE_ID}/devices")]
    assert integration and "filter=probe-filter" in integration[0].query
    sm = [s for s in up.served if s.path == "/v1/devices"]
    assert sm and "hostIds" in sm[0].query and "time=" in sm[0].query
    assert result["data"] == integration[0].body["data"]
    assert result["totalCount"] == integration[0].body["totalCount"]
    assert result["_siteManagerDevices"]["data"]
    assert "incomplete" not in result


async def test_get_latest_firmware_versions_propagates_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def integration(*_: Any, **__: Any) -> dict[str, Any]:
        return {"data": [], "totalCount": 9}

    async def managed(*_: Any, **__: Any) -> dict[str, Any]:
        return {"data": [], "incomplete": True, "incompleteReason": "cap"}

    monkeypatch.setattr(admin.device_mgmt, "_list_site_devices", integration)
    monkeypatch.setattr(admin.site_manager, "list_devices", managed)
    result = await admin.get_latest_firmware_versions(None, None, HOST, SITE)  # type: ignore[arg-type]
    assert result["incomplete"] is True
    assert result["incompleteReason"] == "Site Manager: cap"
    assert result["totalCount"] == 9


INVALID_CALLS: list[tuple[str, dict[str, Any]]] = [
    ("cancel_controller_backup", {"host": " ", "site": SITE, "backup_id": "b"}),
    ("send_test_email", {"host": HOST, "site": "", "email": "a@example.com"}),
    ("set_cloud_access_registration", {"host": HOST, "site": SITE, "action": "nope"}),
    (
        "manage_firmware_cache",
        {"host": HOST, "site": SITE, "action": "x", "device": "d", "version": "v"},
    ),
    ("generate_support_file", {"host": HOST, "site": SITE, "mac": "not-a-mac"}),
    ("get_support_file", {"host": HOST, "site": SITE, "mac": "02:00:5e:00:00"}),
    ("resend_mfa_code", {"host": HOST, "mfa_type": "..", "mfa_id": "m"}),
    ("resend_mfa_code", {"host": HOST, "mfa_type": "a", "mfa_id": "m", "body": {"cmd": "x"}}),
    ("restore_controller_backup", {"host": HOST, "site": SITE, "body": {"cmd": "x"}}),
    ("link_ubiquiti_sso_account", {"host": HOST, "site": SITE, "command": "Bad Cmd"}),
    ("update_my_admin_profile", {"host": HOST, "profile": {}}),
    ("get_latest_firmware_versions", {"host": HOST, "site": " "}),
    (
        "set_controller_system_parameter",
        {"host": HOST, "site": SITE, "key": "k", "value": float("nan")},
    ),
]


@pytest.mark.parametrize(("name", "args"), INVALID_CALLS)
async def test_invalid_input_fails_before_any_request(
    monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any]
) -> None:
    up = uh.FakeUpstream()
    uh.install(monkeypatch, up)
    with pytest.raises(ToolError):
        await server.mcp.call_tool(name, args)
    assert up.served == []


@pytest.mark.parametrize("redact", [True, False])
async def test_classic_rejection_raises_with_the_full_upstream_body(
    monkeypatch: pytest.MonkeyPatch, redact: bool
) -> None:
    # The fake controller echoes the SMTP password it was sent, so the scrub is exercised.
    body = {
        "meta": {"rc": "error", "msg": "api.err.SmtpFailed"},
        "data": [{"why": "x" * 300, "x_password": "probe-pw-77", "echo": "auth probe-pw-77"}],
    }
    with pytest.raises(Exception) as caught:
        await _call(
            monkeypatch,
            "send_test_email",
            {"host": HOST, "site": SITE, "email": "a@example.com", "x_password": "probe-pw-77"},
            upstream={"classic_rc_body": body},
            redact_secrets=redact,
        )
    message = str(caught.value)
    assert "api.err.SmtpFailed" in message
    assert "x" * 300 in message  # never truncated
    if redact:
        # UNIFI_REDACT_SECRETS on: the echoed SMTP password is scrubbed from the error.
        assert "probe-pw-77" not in message
        assert '"x_password":"***REDACTED***"' in message
    else:
        # Off (the default): errors carry the upstream body verbatim (CONFIGURATION.md).
        assert '"x_password":"probe-pw-77"' in message


@pytest.mark.parametrize("redact", [True, False])
async def test_link_sso_rejection_raises_with_the_full_upstream_body(
    monkeypatch: pytest.MonkeyPatch, redact: bool
) -> None:
    # The fake controller echoes the SSO password it was sent, so the scrub is exercised.
    body = {
        "meta": {"rc": "error", "msg": "api.err.SsoFailed"},
        "data": [{"x_ubic_password": "probe-pw-78", "echo": "login probe-pw-78"}],
    }
    with pytest.raises(Exception, match="api.err.SsoFailed") as caught:
        await _call(
            monkeypatch,
            "link_ubiquiti_sso_account",
            {"host": HOST, "site": SITE, "command": "probe-cmd", "x_ubic_password": "probe-pw-78"},
            upstream={"classic_rc_body": body},
            redact_secrets=redact,
        )
    # Scrubbed only under UNIFI_REDACT_SECRETS; verbatim with it off (the default).
    assert ("probe-pw-78" in str(caught.value)) is not redact


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("cancel_controller_backup", {"backup_id": "b"}),
        ("link_ubiquiti_sso_account", {"command": "probe-cmd"}),
        ("generate_support_file", {"mac": MAC}),
        ("restore_controller_backup", {"filename": "a.unf"}),
    ],
)
async def test_dry_run_returns_the_preview_and_never_writes(
    monkeypatch: pytest.MonkeyPatch, name: str, args: dict[str, Any]
) -> None:
    result, up = await _call(monkeypatch, name, {"host": HOST, "site": SITE, **args}, dry_run=True)
    assert result["status"] == "dry_run"
    assert result["dryRun"] is True
    assert result["message"] == DRY_RUN_MESSAGE
    assert set(result["preview"]) >= {"method", "path", "body"}
    assert "_verified" not in result
    assert up.writes() == []


async def test_profile_dry_run_previews_the_merged_put(monkeypatch: pytest.MonkeyPatch) -> None:
    result, up = await _call(
        monkeypatch,
        "update_my_admin_profile",
        {"host": HOST, "profile": {"name": "me"}},
        dry_run=True,
    )
    assert result["status"] == "dry_run"
    assert result["preview"]["method"] == "PUT"
    assert result["preview"]["body"] == {"name": "me"}
    assert up.writes() == []


async def test_registration_is_typed_documented_and_derived() -> None:
    mcp = FastMCP("controller-admin")
    network_registrar.register_6(mcp, lambda: (None, None))
    tools = {tool.name: tool for tool in await mcp.list_tools()}
    assert set(tools) == TOOL_NAMES
    writes = derive_write_tools(list(tools.values()))
    assert writes == TOOL_NAMES - READS
    for name, tool in tools.items():
        description = tool.description or ""
        assert len(description) <= 2048, name
        for field in tool.parameters["properties"].values():
            assert "e.g." in field.get("description", ""), (name, field)
            assert field.get("type") or field.get("anyOf"), (name, field)
        read_only = tool.annotations.read_only_hint if tool.annotations else None
        assert read_only is (name in READS), name
        if name not in READS:
            assert "dry-run preview" in description, name
            assert "Consequence:" in description, name
    assert TOOL_NAMES <= {tool.name for tool in await server.mcp.list_tools()}


async def test_non_first_key_owned_host_routes_to_that_key(
    monkeypatch: pytest.MonkeyPatch, multikey_client: Any, multikey_registry: Any
) -> None:
    up = uh.FakeUpstream(hosts_by_key={"k-alpha": [], "k-beta": [copy.deepcopy(uh.HOST_RECORD)]})

    async def http_session(key: Any) -> httpx.AsyncClient:
        if key.label not in multikey_client._clients:
            multikey_client._clients[key.label] = httpx.AsyncClient(
                base_url=multikey_client._settings.api_base_url,
                headers={"X-API-KEY": key.key},
                transport=httpx.MockTransport(up),
            )
        return multikey_client._clients[key.label]

    monkeypatch.setattr(multikey_client, "_get_client", http_session)
    await admin.cancel_controller_backup(multikey_client, multikey_registry, HOST, SITE, "b")
    await admin.cancel_controller_backup(multikey_client, multikey_registry, HOST, SITE, "b")
    await admin.reboot_unifi_os_console(multikey_client, multikey_registry, HOST)
    served = [s for s in up.served if not s.resolution]
    assert len(served) == 3 and all(s.api_key == "k-beta" for s in served)
    assert any(s.path.endswith("/cmd/backup") for s in served)
    assert any(s.path.endswith("/api/system/reboot") for s in served)
    await multikey_client.close()


# ---------------------------------------------------------------------------
# Stored-backup producer: poll with reads only, guard retention, never retry writes.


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


# ---------------------------------------------------------------------------
# Exercise the new write through MCP and the real client policy chokepoint.


@pytest.mark.parametrize("policy", ["allow", "deny", "dry-run"])
async def test_mcp_serves_producer_and_obeys_write_policy(monkeypatch, policy):
    from unittest.mock import AsyncMock

    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    writes = []
    reads = []

    def upstream(request):
        if request.method == "GET":
            return httpx.Response(
                200, json={"meta": {"rc": "ok"}, "data": [{"autobackup_max_files": 5}]}
            )
        body = __import__("json").loads(request.content)
        if body["cmd"] == "list-backups":
            reads.append(body)
            return httpx.Response(
                200,
                json={"meta": {"rc": "ok"}, "data": [{"filename": "new.unf"}] if writes else []},
            )
        writes.append(body)
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"backup_id": "new-id"}]})

    client = UniFiClient(Settings(api_key="synthetic-test-key"))
    monkeypatch.setattr(
        UniFiClient,
        "_new_http_client",
        lambda *_: httpx.AsyncClient(
            base_url="https://example.invalid", transport=httpx.MockTransport(upstream)
        ),
    )
    monkeypatch.setattr(admin, "_site", AsyncMock(return_value=(None, "host", "default")))
    mcp = FastMCP("stored-backup-test")
    registrar.register_6(mcp, lambda: (client, None))
    try:
        if policy == "deny":
            with pytest.raises(Exception, match="(?i)denied|disabled|refused|policy"):
                await mcp.call_tool("create_stored_backup", {"host": "host", "site": "default"})
            assert writes == []
        else:
            result = await mcp.call_tool(
                "create_stored_backup", {"host": "host", "site": "default"}
            )
            assert result.is_error is False
            assert len(writes) == (1 if policy == "allow" else 0)
            assert len(reads) == (2 if policy == "allow" else 1)
    finally:
        await client.close()


async def test_full_server_producer_uses_opt_in_synthetic_backup_scenario(monkeypatch):
    from tests import upstream_harness as uh
    from unifi_fabric import server

    upstream = uh.FakeUpstream()
    client = uh.install(monkeypatch, upstream)
    try:
        result = uh.result_payload(
            await server.mcp.call_tool("create_stored_backup", {"host": uh.HOST, "site": uh.SITE})
        )
        assert result["_retention"]["settled"] is True
        assert result["_retention"]["newlyListed"] == ["new.unf"]
        assert len(upstream.writes()) == 1
        assert upstream.writes()[0].sent_json == {"cmd": "async-backup", "days": -1}
    finally:
        await client.close()


@pytest.mark.parametrize("argument", [{"days": True}, {"poll_count": True}])
async def test_server_boolean_integer_arguments_never_reach_transport(monkeypatch, argument):
    from tests import upstream_harness as uh
    from unifi_fabric import server

    upstream = uh.FakeUpstream()
    client = uh.install(monkeypatch, upstream, redact_secrets=True)
    try:
        with pytest.raises(Exception, match="integer"):
            await server.mcp.call_tool(
                "create_stored_backup", {"host": uh.HOST, "site": uh.SITE, **argument}
            )
        assert upstream.served == []
    finally:
        await client.close()


@pytest.mark.parametrize("days", [-1, -2])
async def test_real_client_retries_post_write_listing_503_until_stable(monkeypatch, days):
    from tests import upstream_harness as uh
    from unifi_fabric import server

    class PendingBackup(uh.FakeUpstream):
        failed_listing = False

        def __call__(self, request):
            body = uh.request_json(request)
            if (
                request.method == "POST"
                and request.url.path.endswith("/cmd/backup")
                and isinstance(body, dict)
                and body.get("cmd") == "list-backups"
                and self.writes()
                and not self.failed_listing
            ):
                self.failed_listing = True
                error = {"error": "backup-pending"}
                self._record(request, 503, error, False)
                return httpx.Response(503, json=error)
            return super().__call__(request)

    upstream = PendingBackup()
    client = uh.install(monkeypatch, upstream, redact_secrets=True)
    try:
        result = uh.result_payload(
            await server.mcp.call_tool(
                "create_stored_backup",
                {"host": uh.HOST, "site": uh.SITE, "days": days},
            )
        )
        retention = result["_retention"]
        assert retention["settled"] is True
        assert retention["newlyListed"] == ["new.unf"]
        assert result["_polls"] == 2
        assert len(retention["readErrors"]) == 1
        assert "backup-pending" in retention["readErrors"][0]
        assert "_readAfterError" not in result
        assert len(upstream.writes()) == 1
        listings = [
            row.status
            for row in upstream.served
            if isinstance(row.sent_json, dict) and row.sent_json.get("cmd") == "list-backups"
        ]
        assert listings == [200, 503, 200]
        assert upstream.writes()[0].sent_json["days"] == days
    finally:
        await client.close()


async def test_poll_controls_schema_publishes_bounds_and_request_budget_without_newline():
    app = FastMCP("stored-backup-schema")
    registrar.register_6(app, lambda: (None, None))
    from unifi_fabric import server

    for tool in [
        await app.get_tool("create_stored_backup"),
        await server.mcp.get_tool("create_stored_backup"),
    ]:
        count = tool.parameters["properties"]["poll_count"]
        assert (count["minimum"], count["maximum"], count["default"]) == (1, 100, 12)
        assert "\n" not in count["description"]
        assert "100 requests per minute" in count["description"]
        interval = tool.parameters["properties"]["poll_interval_seconds"]
        assert (interval["minimum"], interval["default"]) == (0, 5.0)


@pytest.mark.parametrize("policy", ["deny", "dry-run"])
@pytest.mark.parametrize("retention", ["full", "unknown", "unreadable"])
async def test_product_policy_refusal_precedes_preflight_but_preview_requires_retention(
    monkeypatch, policy, retention
):
    from unittest.mock import AsyncMock

    from tests import upstream_harness as uh
    from unifi_fabric import server
    from unifi_fabric.client import UniFiConnectionError

    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    upstream = uh.FakeUpstream()
    client = uh.install(monkeypatch, upstream, redact_secrets=True)
    resolve = AsyncMock(return_value=(None, uh.HOST, "default"))
    listing = AsyncMock(return_value=[{"filename": "operator.unf"}])
    settings = AsyncMock(
        return_value={"data": [{"autobackup_max_files": 1 if retention == "full" else None}]}
    )
    if retention == "unreadable":
        settings.side_effect = UniFiConnectionError("retention read unavailable", status=503)
    monkeypatch.setattr(admin, "_site", resolve)
    monkeypatch.setattr(admin, "_stored_backup_listing", listing)
    monkeypatch.setattr(client, "get", settings)
    expected = (
        "write_denied"
        if policy == "deny"
        else ("retention read unavailable" if retention == "unreadable" else "retention guard")
    )
    try:
        with pytest.raises(Exception, match=expected):
            await server.mcp.call_tool("create_stored_backup", {"host": uh.HOST, "site": uh.SITE})
        assert upstream.served == []
        if policy == "deny":
            resolve.assert_not_awaited()
            listing.assert_not_awaited()
            settings.assert_not_awaited()
        else:
            resolve.assert_awaited_once()
            listing.assert_awaited_once()
            settings.assert_awaited_once()
    finally:
        await client.close()
