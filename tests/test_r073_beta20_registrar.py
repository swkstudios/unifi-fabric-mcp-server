"""Exercise the new write through MCP and the real client policy chokepoint."""

import httpx
import pytest
from fastmcp import FastMCP

from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.families.network import network_controller_admin as admin
from unifi_fabric.families.network import registrar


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
