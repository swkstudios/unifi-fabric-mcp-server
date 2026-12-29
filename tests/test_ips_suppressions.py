"""IPS signature suppression tools (list / create / delete) over Classic /rest/setting/ips.

Hermetic: a stateful synthetic client (TEST-NET addresses); no controller is contacted.
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any

import httpx
import pytest

from tests import upstream_harness as uh
from tests.test_network_security_diagnostics import HOST, SITE, Registry
from unifi_fabric import server
from unifi_fabric.client import DRY_RUN_MESSAGE
from unifi_fabric.families.network import network_security_diagnostics as nsd
from unifi_fabric.read_only import ReadOnlyModeError

URL = "/v1/connector/consoles/host-1/proxy/network/api/s/default/rest/setting/ips"
WHITELIST = [{"direction": "both", "mode": "ip", "value": "192.0.2.250"}]
SCOPED = {"direction": "both", "mode": "ip", "value": "192.0.2.10"}


def _setting(alerts: list[dict[str, Any]] | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "_id": "0000000000000000000000a1",
        "key": "ips",
        "ips_mode": "ips",
        "dns_filters": [],
        "suppression": {"alerts": alerts or [], "whitelist": copy.deepcopy(WHITELIST)},
        **extra,
    }


class Client:
    """A stateful Classic /setting/ips fake. ``drop`` makes a PUT answer 200 and store nothing."""

    def __init__(self, setting: Any = None, *, drop: bool = False, dry_run: bool = False) -> None:
        self.doc = setting if setting is not None else _setting()
        self.drop = drop
        self.dry_run = dry_run
        self.fail_reads_after_write = False
        self.calls: list[tuple[str, str, Any]] = []
        self.audited: list[tuple[str, str]] = []

    def audit_refusal(self, *, tool: str, reason: str) -> None:
        self.audited.append((tool, reason))

    async def get(self, path: str, *, key: None, params: Any = None) -> Any:
        self.calls.append(("GET", path, None))
        if self.fail_reads_after_write and any(c[0] == "PUT" for c in self.calls):
            raise httpx.ReadTimeout("read-after failed")
        return {"meta": {"rc": "ok"}, "data": [copy.deepcopy(self.doc)]}

    def mutation_version(self, _path: str, _lease: Any) -> int:
        return 0

    async def put(self, path: str, *, key: None, json: Any = None, **_guard: Any) -> Any:
        self.calls.append(("PUT", path, copy.deepcopy(json)))
        if self.dry_run:
            return {
                "status": "dry_run",
                "dryRun": True,
                "message": DRY_RUN_MESSAGE,
                "preview": {"method": "PUT", "path": path, "params": None, "body": json},
            }
        if not self.drop:
            self.doc.update(copy.deepcopy(json))
        return {"meta": {"rc": "ok"}, "data": []}

    @property
    def puts(self) -> list[Any]:
        return [c[2] for c in self.calls if c[0] == "PUT"]


def _alerts(client: Client) -> list[dict[str, Any]]:
    return client.doc["suppression"]["alerts"]


# ------------------------------------------------------------------ registration


def test_tools_are_registered_with_derived_annotations() -> None:
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    assert tools["list_ips_suppressions"].annotations.read_only_hint is True
    for name in ("create_ips_suppression", "delete_ips_suppression"):
        assert tools[name].annotations.read_only_hint is False
        assert len(tools[name].description or "") <= 2048


# ------------------------------------------------------------------ list


async def test_list_returns_envelope_verbatim_with_additive_summary() -> None:
    alerts = [
        {"gid": 1, "id": 2210054, "type": "all"},
        {"gid": 1, "id": 2001219, "type": "track", "tracking": [SCOPED]},
    ]
    client = Client(_setting(alerts))
    result = await nsd.list_ips_suppressions(client, Registry(), HOST, SITE)
    assert result["meta"] == {"rc": "ok"}
    assert result["data"] == [client.doc]
    assert result["_suppressions"] == [
        {"signature_id": 2210054, "gid": 1, "type": "all", "tracking": []},
        {"signature_id": 2001219, "gid": 1, "type": "track", "tracking": [SCOPED]},
    ]
    assert [c[:2] for c in client.calls] == [("GET", URL)]


@pytest.mark.parametrize(
    "setting",
    [{"key": "ips"}, {"key": "ips", "suppression": {}}, {"key": "ips", "suppression": None}],
)
async def test_list_handles_missing_or_empty_suppression(setting: dict[str, Any]) -> None:
    result = await nsd.list_ips_suppressions(Client(setting), Registry(), HOST, SITE)
    assert result["_suppressions"] == []
    assert result["data"] == [setting]


async def test_list_routes_beta_owned_host_on_beta_key(
    monkeypatch, multikey_client, multikey_registry
):
    up = uh.FakeUpstream(hosts_by_key={"k-alpha": [], "k-beta": [copy.deepcopy(uh.HOST_RECORD)]})

    async def http_session(key):
        if key.label not in multikey_client._clients:
            multikey_client._clients[key.label] = httpx.AsyncClient(
                base_url=multikey_client._settings.api_base_url,
                headers={"X-API-KEY": key.key},
                transport=httpx.MockTransport(up),
            )
        return multikey_client._clients[key.label]

    monkeypatch.setattr(multikey_client, "_get_client", http_session)
    await nsd.list_ips_suppressions(multikey_client, multikey_registry, uh.HOST, uh.SITE)
    served = [s for s in up.served if not s.resolution]
    assert served
    assert all(s.api_key == "k-beta" for s in served)
    await multikey_client.close()


# ------------------------------------------------------------------ create


async def test_create_global_preserves_everything_else() -> None:
    other = {"gid": 1, "id": 1, "type": "track", "tracking": [SCOPED], "note": "keep"}
    client = Client(_setting([other], extra_key=1))
    client.doc["suppression"]["future_key"] = {"x": 1}
    result = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 2210054)
    assert result["_verified"] is True
    assert len(client.puts) == 1
    sent = client.puts[0]
    assert set(sent) == {"suppression"}
    assert sent["suppression"]["whitelist"] == WHITELIST
    assert sent["suppression"]["future_key"] == {"x": 1}
    assert sent["suppression"]["alerts"] == [other, {"gid": 1, "id": 2210054, "type": "all"}]
    assert client.doc["ips_mode"] == "ips"


async def test_create_scoped_adds_track_entry_and_merges_into_existing() -> None:
    client = Client()
    result = await nsd.create_ips_suppression(
        client, Registry(), HOST, SITE, 2001219, ip_or_cidr="192.0.2.10"
    )
    assert result["_verified"] is True
    assert _alerts(client) == [{"gid": 1, "id": 2001219, "type": "track", "tracking": [SCOPED]}]
    await nsd.create_ips_suppression(
        client, Registry(), HOST, SITE, 2001219, ip_or_cidr="198.51.100.0/24", direction="src"
    )
    assert _alerts(client)[0]["tracking"] == [
        SCOPED,
        {"direction": "src", "mode": "subnet", "value": "198.51.100.0/24"},
    ]
    assert len(_alerts(client)) == 1
    assert client.doc["suppression"]["whitelist"] == WHITELIST


async def test_create_accepts_ipv6() -> None:
    client = Client()
    await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 5, ip_or_cidr="2001:db8::1")
    assert _alerts(client)[0]["tracking"][0]["value"] == "2001:db8::1"
    assert _alerts(client)[0]["tracking"][0]["mode"] == "ip"


async def test_create_duplicate_is_a_no_op_without_put() -> None:
    client = Client(_setting([{"gid": 1, "id": 7, "type": "track", "tracking": [SCOPED]}]))
    result = await nsd.create_ips_suppression(
        client, Registry(), HOST, SITE, 7, ip_or_cidr="192.0.2.10"
    )
    assert client.puts == []
    assert result["_note"] == "no change needed"
    result = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 8)
    assert len(client.puts) == 1
    again = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 8)
    assert again["_note"] == "no change needed"
    assert len(client.puts) == 1


async def test_create_dry_run_previews_the_put() -> None:
    client = Client(dry_run=True)
    result = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 9)
    assert result["status"] == "dry_run"
    assert result["preview"]["body"]["suppression"]["alerts"] == [
        {"gid": 1, "id": 9, "type": "all"}
    ]
    assert _alerts(client) == []


async def test_create_dry_run_previews_even_when_already_present() -> None:
    client = Client(_setting([{"gid": 1, "id": 9, "type": "all"}]), dry_run=True)
    result = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 9)
    assert result["status"] == "dry_run"


async def test_create_under_deny_sends_no_request(monkeypatch) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "deny")
    client = Client()
    with pytest.raises(ReadOnlyModeError):
        await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 9)
    assert client.calls == []
    assert client.audited and client.audited[0][0] == "create_ips_suppression"


async def test_create_silent_drop_is_reported_unverified() -> None:
    client = Client(drop=True)
    result = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 9)
    assert result["_verified"] is False
    assert "_verificationNote" in result
    assert len(client.puts) == 1


async def test_silent_drop_on_a_site_with_ips_disabled_says_so() -> None:
    client = Client(_setting(ips_mode="disabled"), drop=True)
    create = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 9)
    assert create["_verified"] is False
    assert "IPS is disabled on this site" in create["_verificationNote"]
    seeded = Client(_setting([{"gid": 1, "id": 1, "type": "all"}], ips_mode="disabled"), drop=True)
    delete = await nsd.delete_ips_suppression(seeded, Registry(), HOST, SITE, 1)
    assert delete["_verified"] is False
    assert "IPS is disabled on this site" in delete["_verificationNote"]


async def test_silent_drop_with_ips_enabled_keeps_the_generic_note() -> None:
    client = Client(_setting(ips_mode="ids"), drop=True)
    result = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 9)
    assert result["_verified"] is False
    assert "silently drops a value it does not accept" in result["_verificationNote"]
    assert "disabled" not in result["_verificationNote"]


async def test_create_read_after_failure_reports_unknown() -> None:
    client = Client()
    client.fail_reads_after_write = True
    result = await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 9)
    assert result["_verified"] is None
    assert "ReadTimeout" in result["_readAfterError"]
    assert len(client.puts) == 1


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"signature_id": 0}, "signature_id must be a positive integer"),
        ({"signature_id": -1}, "signature_id must be a positive integer"),
        ({"signature_id": True}, "signature_id must be a positive integer"),
        ({"signature_id": 1, "gid": 0}, "gid must be a positive integer"),
        ({"signature_id": 1, "direction": "up"}, "direction must be one of"),
        ({"signature_id": 1, "direction": "src"}, "direction applies only with ip_or_cidr"),
        ({"signature_id": 1, "direction": "dest"}, "direction applies only with ip_or_cidr"),
        ({"signature_id": 1, "ip_or_cidr": ""}, "ip_or_cidr must be an IPv4"),
        ({"signature_id": 1, "ip_or_cidr": "not-an-ip"}, "ip_or_cidr must be an IPv4"),
        ({"signature_id": 1, "ip_or_cidr": "192.0.2.0/33"}, "ip_or_cidr must be an IPv4"),
    ],
)
@pytest.mark.parametrize("tool", ["create_ips_suppression", "delete_ips_suppression"])
async def test_invalid_arguments_are_refused_before_any_request(tool, kwargs, message) -> None:
    client = Client()
    with pytest.raises(ValueError, match=message):
        await getattr(nsd, tool)(client, Registry(), HOST, SITE, **kwargs)
    assert client.calls == []


@pytest.mark.parametrize("tool", ["create_ips_suppression", "delete_ips_suppression"])
@pytest.mark.parametrize("direction", ["src", "dest"])
async def test_direction_without_ip_is_refused_and_classified(tool, direction) -> None:
    from tools import refusals

    client = Client(_setting([{"gid": 1, "id": 9, "type": "all"}]))
    with pytest.raises(ValueError, match="direction applies only with ip_or_cidr") as exc:
        await getattr(nsd, tool)(client, Registry(), HOST, SITE, 9, direction=direction)
    assert client.calls == []
    classified = refusals.classify(str(exc.value))
    assert classified is not None and classified.id == "ips-suppression-argument"


async def test_direction_both_without_ip_is_still_global() -> None:
    client = Client()
    await nsd.create_ips_suppression(client, Registry(), HOST, SITE, 9, direction="both")
    assert _alerts(client) == [{"gid": 1, "id": 9, "type": "all"}]


def test_direction_is_a_closed_enum_in_the_tool_schema() -> None:
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    for name in ("create_ips_suppression", "delete_ips_suppression"):
        assert tools[name].parameters["properties"]["direction"]["enum"] == [
            "both",
            "src",
            "dest",
        ]


# ------------------------------------------------------------------ delete


async def test_delete_global_leaves_siblings_and_whitelist() -> None:
    sibling = {"gid": 1, "id": 2, "type": "track", "tracking": [SCOPED]}
    client = Client(_setting([{"gid": 1, "id": 1, "type": "all"}, sibling]))
    result = await nsd.delete_ips_suppression(client, Registry(), HOST, SITE, 1)
    assert result["deleted"] is True
    assert result["_verified"] is True
    assert client.puts == [{"suppression": {"alerts": [sibling], "whitelist": WHITELIST}}]


async def test_delete_one_tracking_item_keeps_entry_then_drops_it_when_last() -> None:
    other = {"direction": "src", "mode": "subnet", "value": "198.51.100.0/24"}
    client = Client(_setting([{"gid": 1, "id": 3, "type": "track", "tracking": [SCOPED, other]}]))
    result = await nsd.delete_ips_suppression(
        client, Registry(), HOST, SITE, 3, ip_or_cidr="192.0.2.10"
    )
    assert result["_verified"] is True
    assert _alerts(client) == [{"gid": 1, "id": 3, "type": "track", "tracking": [other]}]
    await nsd.delete_ips_suppression(
        client, Registry(), HOST, SITE, 3, ip_or_cidr="198.51.100.0/24", direction="src"
    )
    assert _alerts(client) == []
    assert client.doc["suppression"]["whitelist"] == WHITELIST


@pytest.mark.parametrize(
    "kwargs",
    [
        {"signature_id": 99},
        {"signature_id": 3, "ip_or_cidr": "192.0.2.99"},
        {"signature_id": 3, "ip_or_cidr": "192.0.2.10", "direction": "src"},
        {"signature_id": 3},  # only a scoped entry exists: global delete must not remove it
        {"signature_id": 4, "ip_or_cidr": "192.0.2.10"},  # global entry has no tracking item
    ],
)
async def test_delete_missing_entry_raises_with_zero_puts(kwargs) -> None:
    client = Client(
        _setting(
            [
                {"gid": 1, "id": 3, "type": "track", "tracking": [SCOPED]},
                {"gid": 1, "id": 4, "type": "all"},
            ]
        )
    )
    with pytest.raises(ValueError, match="not found"):
        await nsd.delete_ips_suppression(client, Registry(), HOST, SITE, **kwargs)
    assert client.puts == []


async def test_delete_dry_run_shape() -> None:
    client = Client(_setting([{"gid": 1, "id": 1, "type": "all"}]), dry_run=True)
    result = await nsd.delete_ips_suppression(client, Registry(), HOST, SITE, 1)
    assert result["status"] == "dry_run"
    assert result["deleted"] is False
    assert result["message"] == DRY_RUN_MESSAGE
    assert result["response"]["status"] == "dry_run"
    assert _alerts(client) == [{"gid": 1, "id": 1, "type": "all"}]


async def test_delete_under_deny_sends_no_request(monkeypatch) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "deny")
    client = Client(_setting([{"gid": 1, "id": 1, "type": "all"}]))
    with pytest.raises(ReadOnlyModeError):
        await nsd.delete_ips_suppression(client, Registry(), HOST, SITE, 1)
    assert client.calls == []


async def test_delete_silent_drop_is_reported_unverified() -> None:
    client = Client(_setting([{"gid": 1, "id": 1, "type": "all"}]), drop=True)
    result = await nsd.delete_ips_suppression(client, Registry(), HOST, SITE, 1)
    assert result["deleted"] is True
    assert result["_verified"] is False
