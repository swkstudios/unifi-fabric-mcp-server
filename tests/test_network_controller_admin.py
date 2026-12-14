"""Network controller administration tools: routes, bodies, validation, verification.

Hermetic: the real server, client and registry run against the synthetic fake upstream
(``tests.upstream_harness``); no controller is contacted.
"""

from __future__ import annotations

import base64
import copy
import json
from typing import Any

import httpx
import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from tests import upstream_harness as uh
from unifi_fabric import server
from unifi_fabric._read_only_audit import derive_write_tools
from unifi_fabric.client import DRY_RUN_MESSAGE, UNSENT_META_KEY, WriteNotSentError
from unifi_fabric.families.network import network_controller_admin as admin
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
