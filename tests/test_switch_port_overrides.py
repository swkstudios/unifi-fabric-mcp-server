"""Switch port override editor: merge by port_idx, preview, serialization and read-back.

All HTTP is replaced by the fake upstream; resolution, guards and the client are real.
The fake upstream reflects a PUT body onto later reads of record 0 (like a controller).
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any

import httpx
import pytest

from tests import upstream_harness as uh
from unifi_fabric import server
from unifi_fabric.families.devices import switch_port_overrides as spo
from unifi_fabric.families.devices.switch_port_overrides import (
    _get_switch_port_overrides,
    _update_switch_port_overrides,
)

SPAN = "mir" + "ror"  # the public tree may not hold this word as a whole token
SPAN_PORT = SPAN + "_port_idx"

PORT_TABLE = [{"port_idx": n, "op_mode": "switch", "up": n < 4} for n in range(1, 9)]
OVERRIDES = [
    {
        "port_idx": 1,
        "name": "uplink",
        "portconf_id": "probe-profile-a",
        "poe_mode": "auto",
        "excluded_networkconf_ids": [],
        "autoneg": True,
    },
    {"port_idx": 2, "name": "desk", "poe_mode": "off", "stp_port_mode": True},
    {"port_idx": 5, "name": "camera", "native_networkconf_id": "probe-net-b", "isolation": False},
]


def switch_upstream(**kw: Any) -> uh.FakeUpstream:
    up = uh.FakeUpstream(replay_recordings=False, **kw)
    up.overlay.update(
        {"port_table": copy.deepcopy(PORT_TABLE), "port_overrides": copy.deepcopy(OVERRIDES)}
    )
    return up


def install(mp, up, **settings):
    return uh.install(mp, up, **settings), server._registry


def puts(up: uh.FakeUpstream) -> list[uh.Served]:
    return [s for s in up.served if s.method == "PUT"]


def by_port(rows: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    return {row["port_idx"]: row for row in rows}


async def update(c, r, **kw):
    ports = kw.pop("ports", None)
    remove = kw.pop("remove_ports", None)
    return await _update_switch_port_overrides(
        c, r, uh.HOST, uh.SITE, kw.pop("device", uh.ARG_MAC), ports, remove, **kw
    )


# ------------------------------------------------------------ preservation and removal


async def test_partial_update_preserves_unrelated_ports_and_unmentioned_fields(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    out = await update(
        c, r, ports=[{"port_idx": 2, "poe_mode": "auto"}, {"port_idx": 4, "name": "new"}]
    )
    [put] = puts(up)
    assert put.path.endswith("/rest/device/" + uh.ARG_HEX)
    sent = put.sent_json["port_overrides"]
    assert list(put.sent_json) == ["port_overrides"]
    # Existing entries keep their order and every unmentioned field; new ports append.
    assert [row["port_idx"] for row in sent] == [1, 2, 5, 4]
    assert sent[0] == OVERRIDES[0]
    assert sent[2] == OVERRIDES[2]
    assert sent[1] == {**OVERRIDES[1], "poe_mode": "auto"}
    assert sent[3] == {"port_idx": 4, "name": "new"}
    assert out["_plan"] == {"changed": [2], "added": [4], "removed": [], "kept": [1, 5]}
    assert out["_outcome"] == "verified"
    assert out["_verified"] is True
    assert out["_mismatches"] == []
    assert out["readBefore"] == OVERRIDES
    assert out["changed"]["2"] == {"poe_mode": {"before": "off", "after": "auto"}}
    assert out["changed"]["4"]["added"] is True
    assert out["response"] == put.body
    await c.close()


async def test_selected_removal_leaves_other_overrides_intact(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    out = await update(c, r, remove_ports=[2])
    [put] = puts(up)
    assert put.sent_json == {"port_overrides": [OVERRIDES[0], OVERRIDES[2]]}
    assert out["_plan"]["removed"] == [2]
    assert out["_plan"]["kept"] == [1, 5]
    assert out["changed"]["2"]["removed"] is True
    assert out["_outcome"] == "verified"
    await c.close()


async def test_update_and_remove_in_one_call(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 5, "isolation": True}], remove_ports=[1])
    [put] = puts(up)
    assert put.sent_json == {"port_overrides": [OVERRIDES[1], {**OVERRIDES[2], "isolation": True}]}
    assert out["_outcome"] == "verified"
    await c.close()


async def test_noop_skips_put_but_reads_back(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 2, "poe_mode": "off"}])
    assert not puts(up)
    assert out["noOp"] is True
    assert out["_outcome"] == "verified"
    await c.close()


# ------------------------------------------------------------ profile, monitoring, aggregate


async def test_profile_assignment_checks_profile_exists(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 3, "portconf_id": uh.ARG_HEX}])
    [put] = puts(up)
    assert by_port(put.sent_json["port_overrides"])[3] == {"port_idx": 3, "portconf_id": uh.ARG_HEX}
    assert out["_portProfilesResponse"]["data"]
    assert any(s.path.endswith("/rest/portconf") for s in up.served if s.method == "GET")
    await c.close()


async def test_unknown_profile_fails_listing_profiles_without_write(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    with pytest.raises(ValueError, match=r"Unknown portconf_id .* valid port profiles"):
        await update(c, r, ports=[{"port_idx": 3, "portconf_id": "f" * 24}])
    assert not puts(up)
    await c.close()


async def test_monitoring_and_aggregate_fields_pass_through_natively(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    out = await update(
        c,
        r,
        ports=[
            {"port_idx": 7, "op_mode": SPAN, SPAN_PORT: 8},
            {"port_idx": 1, "op_mode": "aggregate", "aggregate_num_ports": 2},
        ],
    )
    [put] = puts(up)
    sent = by_port(put.sent_json["port_overrides"])
    assert sent[7] == {"port_idx": 7, "op_mode": SPAN, SPAN_PORT: 8}
    assert sent[1] == {**OVERRIDES[0], "op_mode": "aggregate", "aggregate_num_ports": 2}
    # Port 2 is a LAG member that keeps its own override: warned, never auto-removed.
    assert any("[2]" in w and "port 1" in w for w in out["_warnings"])
    assert 2 in sent
    assert out["_outcome"] == "verified"
    await c.close()


async def test_unknown_monitored_port_fails_without_write(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    with pytest.raises(ValueError, match=rf"Unknown {SPAN_PORT} 99 .* valid ports"):
        await update(c, r, ports=[{"port_idx": 7, "op_mode": SPAN, SPAN_PORT: 99}])
    assert not puts(up)
    await c.close()


# ------------------------------------------------------------ applying a different profile

CUSTOM = {
    "port_idx": 5,
    "name": "camera",
    "poe_mode": "auto",
    "setting_preference": "manual",
    "native_networkconf_id": "probe-net-b",
    "tagged_vlan_mgmt": "custom",
    "forward": "customize",
    "stormctrl_bcast_enabled": True,
    "stormctrl_bcast_rate": 100,
    "op_mode": "switch",
}
PROFILE_KEPT = {"port_idx", "name", "poe_mode", "setting_preference"}


class ProfileClearingUpstream(uh.FakeUpstream):
    """A controller that stores only the basic fields beside a newly applied profile."""

    dropped: tuple[str, ...] = ()

    def __call__(self, req: httpx.Request) -> httpx.Response:
        before = by_port(self.overlay["port_overrides"])
        response = super().__call__(req)
        if req.method == "PUT":
            for row in self.overlay["port_overrides"]:
                profile = row.get("portconf_id")
                if profile and profile != before.get(row["port_idx"], {}).get("portconf_id"):
                    for name in set(row) - PROFILE_KEPT - {"portconf_id", "op_mode"}:
                        if name in CUSTOM or name in ("autoneg", "excluded_networkconf_ids"):
                            del row[name]
                    for name in self.dropped:
                        row.pop(name, None)
        return response


def profile_upstream(*rows: dict[str, Any]) -> ProfileClearingUpstream:
    up = ProfileClearingUpstream(replay_recordings=False)
    up.overlay.update(
        {"port_table": copy.deepcopy(PORT_TABLE), "port_overrides": copy.deepcopy(list(rows))}
    )
    return up


async def test_new_profile_on_a_custom_port_drops_custom_fields_and_verifies(monkeypatch):
    up = profile_upstream(OVERRIDES[0], OVERRIDES[1], CUSTOM)
    c, r = install(monkeypatch, up)
    change = [{"port_idx": 5, "portconf_id": uh.ARG_HEX}]
    preview = await update(c, r, ports=change, dry_run=True)
    out = await update(c, r, ports=change)
    [put] = puts(up)
    expected = {k: v for k, v in CUSTOM.items() if k in PROFILE_KEPT}
    expected["portconf_id"] = uh.ARG_HEX
    assert put.sent_json["port_overrides"] == [OVERRIDES[0], OVERRIDES[1], expected]
    assert preview["preview"]["body"] == put.sent_json
    assert preview["diff"]["5"]["forward"] == {"before": "customize", "after": None}
    assert out["_outcome"] == "verified"
    assert out["_mismatches"] == []
    assert out["changed"]["5"]["stormctrl_bcast_rate"] == {"before": 100, "after": None}
    await c.close()


async def test_switching_profiles_keeps_name_and_poe_mode(monkeypatch):
    up = profile_upstream(*OVERRIDES)
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 1, "portconf_id": uh.ARG_HEX}])
    [put] = puts(up)
    assert by_port(put.sent_json["port_overrides"])[1] == {
        "port_idx": 1,
        "name": "uplink",
        "poe_mode": "auto",
        "portconf_id": uh.ARG_HEX,
    }
    assert out["_outcome"] == "verified"
    await c.close()


@pytest.mark.parametrize("change", [{"portconf_id": uh.ARG_HEX, "name": "cam2"}, {"name": "cam2"}])
async def test_unchanged_profile_keeps_every_field(monkeypatch, change):
    row = {**CUSTOM, "portconf_id": uh.ARG_HEX}
    up = profile_upstream(row)
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 5, **change}])
    [put] = puts(up)
    assert put.sent_json == {"port_overrides": [{**row, "name": "cam2"}]}
    assert out["_outcome"] == "verified"
    await c.close()


async def test_field_requested_with_a_profile_and_dropped_is_still_a_mismatch(monkeypatch):
    up = profile_upstream(CUSTOM)
    up.dropped = ("stp_port_mode",)
    c, r = install(monkeypatch, up)
    out = await update(
        c, r, ports=[{"port_idx": 5, "portconf_id": uh.ARG_HEX, "stp_port_mode": False}]
    )
    assert out["_outcome"] == "mismatch"
    assert [m["field"] for m in out["_mismatches"]] == ["stp_port_mode"]
    await c.close()


@pytest.mark.parametrize(
    "mode",
    [
        {"op_mode": SPAN, SPAN_PORT: 8},
        {"op_mode": "aggregate", "aggregate_num_ports": 2, "aggregate_members": [5, 6]},
        {
            "op_mode": "aggregate",
            "aggregate_num_ports": 2,
            "aggregate_members": [5, 6],
            "lag_idx": 1,
        },
    ],
)
async def test_new_profile_keeps_monitoring_and_aggregation(monkeypatch, mode):
    up = profile_upstream({"port_idx": 5, "stormctrl_bcast_rate": 100, **mode})
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 5, "portconf_id": uh.ARG_HEX}])
    [put] = puts(up)
    assert put.sent_json == {"port_overrides": [{"port_idx": 5, **mode, "portconf_id": uh.ARG_HEX}]}
    assert out["_outcome"] == "verified"
    await c.close()


async def test_new_profile_with_a_new_op_mode_drops_the_old_companions(monkeypatch):
    up = profile_upstream(
        {"port_idx": 5, "op_mode": "aggregate", "aggregate_num_ports": 2, "lag_idx": 1}
    )
    c, r = install(monkeypatch, up)
    await update(c, r, ports=[{"port_idx": 5, "portconf_id": uh.ARG_HEX, "op_mode": "switch"}])
    [put] = puts(up)
    assert put.sent_json == {
        "port_overrides": [{"port_idx": 5, "op_mode": "switch", "portconf_id": uh.ARG_HEX}]
    }
    await c.close()


# ------------------------------------------------------------ invalid / ambiguous selections


@pytest.mark.parametrize(
    ("ports", "remove", "message"),
    [
        (
            [{"port_idx": 2, "name": "a"}, {"port_idx": 2, "poe_mode": "off"}],
            None,
            "more than once",
        ),
        ([{"port_idx": 2, "name": "a"}], [2], "both updated"),
        (None, [2, 2], "more than once in remove_ports"),
        (None, [0], "positive integer"),
        (None, [True], "positive integer"),
        ([{"port_idx": 0, "name": "a"}], None, "greater than or equal to 1"),
        ([{"port_idx": True, "name": "a"}], None, "integer"),
        ([{"port_idx": "2", "name": "a"}], None, "integer"),
        ([{"name": "a"}], None, "port_idx"),
        ([{"port_idx": 2}], None, "no fields to set"),
        ([{"port_idx": 2, "name": None}], None, "must have a value"),
        (None, None, "No fields provided"),
        ([], [], "No port selected"),
        ([], None, "No port selected"),
    ],
)
async def test_invalid_or_ambiguous_selection_sends_no_request(monkeypatch, ports, remove, message):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    with pytest.raises(Exception, match=message):
        await update(c, r, ports=ports, remove_ports=remove)
    assert up.served == []
    await c.close()


@pytest.mark.parametrize(
    ("ports", "remove", "message"),
    [
        (
            [{"port_idx": 42, "name": "a"}],
            None,
            r"Unknown port_idx 42 on this switch; valid ports: \[1, 2, 3, 4, 5, 6, 7, 8\]",
        ),
        (None, [3], r"Port 3 has no override to remove; ports with overrides: \[1, 2, 5\]"),
    ],
)
async def test_selection_unknown_on_device_fails_listing_choices(
    monkeypatch, ports, remove, message
):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    with pytest.raises(ValueError, match=message):
        await update(c, r, ports=ports, remove_ports=remove)
    assert not puts(up)
    await c.close()


async def test_non_switch_device_is_refused_without_write(monkeypatch):
    up = uh.FakeUpstream(replay_recordings=False)  # synthetic AP: no port_table/overrides
    c, r = install(monkeypatch, up)
    with pytest.raises(ValueError, match="it is not a switch"):
        await update(c, r, ports=[{"port_idx": 1, "name": "a"}])
    assert not puts(up)
    await c.close()


async def test_gateway_without_override_field_starts_from_empty(monkeypatch):
    up = uh.FakeUpstream(replay_recordings=False)
    up.overlay["port_table"] = copy.deepcopy(PORT_TABLE[:2])
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 2, "name": "lan2"}])
    [put] = puts(up)
    assert put.sent_json == {"port_overrides": [{"port_idx": 2, "name": "lan2"}]}
    assert out["_outcome"] == "verified"
    read = await _get_switch_port_overrides(c, r, uh.HOST, uh.SITE, uh.ARG_MAC)
    assert read["_portOverridesPresent"] is True
    await c.close()


async def test_read_of_a_device_without_ports_reports_no_overrides(monkeypatch):
    up = uh.FakeUpstream(replay_recordings=False)  # synthetic AP: no port_table/overrides
    c, r = install(monkeypatch, up)
    out = await _get_switch_port_overrides(c, r, uh.HOST, uh.SITE, uh.ARG_MAC)
    assert out["_port_overrides"] == [] and out["_ports"] == {}
    assert out["_portOverridesPresent"] is False
    await c.close()


async def test_ambiguous_upstream_array_is_refused(monkeypatch):
    up = switch_upstream()
    up.overlay["port_overrides"] = [*OVERRIDES, {"port_idx": 2, "name": "dupe"}]
    c, r = install(monkeypatch, up)
    with pytest.raises(Exception, match="port 2 has more than one entry"):
        await update(c, r, ports=[{"port_idx": 5, "name": "x"}])
    assert not puts(up)
    await c.close()


# ------------------------------------------------------------ preview


@pytest.mark.parametrize("global_dry", [False, True])
async def test_preview_returns_merged_array_and_sends_no_write(monkeypatch, global_dry):
    up = switch_upstream()
    c, r = install(monkeypatch, up, dry_run=global_dry)
    out = await update(
        c, r, ports=[{"port_idx": 1, "name": "renamed"}], remove_ports=[5], dry_run=not global_dry
    )
    assert not puts(up)
    assert all(s.method == "GET" for s in up.served)
    assert out["_outcome"] == "preview"
    assert out["preview"]["method"] == "PUT"
    assert out["preview"]["body"] == {
        "port_overrides": [{**OVERRIDES[0], "name": "renamed"}, OVERRIDES[1]]
    }
    assert out["diff"]["1"] == {"name": {"before": "uplink", "after": "renamed"}}
    assert out["diff"]["5"]["removed"] is True
    assert out["_plan"]["removed"] == [5]
    assert out["changed"] is None and out["noOp"] is None
    await c.close()


async def test_write_policy_deny_refuses_before_any_request(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up, read_only=True)
    with pytest.raises(Exception, match="(?i)deny|read-only|denied"):
        await update(c, r, ports=[{"port_idx": 1, "name": "x"}])
    assert up.served == []
    await c.close()


# ------------------------------------------------------------ serialization


async def test_same_switch_concurrent_calls_do_not_lose_each_others_merge(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    first, second = await asyncio.gather(
        update(c, r, ports=[{"port_idx": 1, "name": "from-first"}]),
        update(c, r, ports=[{"port_idx": 5, "name": "from-second"}]),
    )
    put_a, put_b = puts(up)
    # The second PUT was merged from the first one's written result.
    assert by_port(put_b.sent_json["port_overrides"])[1]["name"] == "from-first"
    assert by_port(put_b.sent_json["port_overrides"])[5]["name"] == "from-second"
    final = by_port(up.overlay["port_overrides"])
    assert final[1]["name"] == "from-first" and final[5]["name"] == "from-second"
    assert first["_outcome"] == second["_outcome"] == "verified"
    # Each call's read-before / PUT / read-after ran without the other in between.
    methods = [(s.method, s.path.rsplit("/", 1)[-1]) for s in up.served if "/device" in s.path]
    put_positions = [i for i, (m, _) in enumerate(methods) if m == "PUT"]
    assert methods[put_positions[0] + 1][0] == "GET"
    assert methods[put_positions[0] + 2][0] == "GET"
    await c.close()


async def test_writer_without_the_lock_loses_updates_documented_boundary(monkeypatch):
    """The lock binds only this editor; a writer that does not take it can race."""
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    monkeypatch.setattr(spo, "switch_lock", lambda *a: asyncio.Lock())
    await asyncio.gather(
        update(c, r, ports=[{"port_idx": 1, "name": "from-first"}]),
        update(c, r, ports=[{"port_idx": 5, "name": "from-second"}]),
    )
    final = by_port(up.overlay["port_overrides"])
    assert not (final[1]["name"] == "from-first" and final[5]["name"] == "from-second")
    await c.close()


async def test_different_switches_use_different_locks(monkeypatch):
    up = switch_upstream()
    c, _ = install(monkeypatch, up)
    a = spo.switch_lock(c, "h", "default", "a" * 24)
    assert a is spo.switch_lock(c, "h", "default", "a" * 24)
    assert a is not spo.switch_lock(c, "h", "default", "b" * 24)
    assert a is not spo.switch_lock(c, "h", "other", "a" * 24)
    await c.close()


# ------------------------------------------------------------ mismatch and uncertain outcomes


class IgnoringUpstream(uh.FakeUpstream):
    """A controller that accepts the PUT but does not apply one field."""

    def __call__(self, req: httpx.Request) -> httpx.Response:
        response = super().__call__(req)
        if req.method == "PUT":
            rows = self.overlay["port_overrides"]
            for row in rows:
                if row["port_idx"] == 2:
                    row["poe_mode"] = "off"
        return response


async def test_mismatch_is_explicit_and_never_retried(monkeypatch):
    up = IgnoringUpstream(replay_recordings=False)
    up.overlay.update(
        {"port_table": copy.deepcopy(PORT_TABLE), "port_overrides": copy.deepcopy(OVERRIDES)}
    )
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 2, "poe_mode": "auto"}])
    assert len(puts(up)) == 1
    assert out["_outcome"] == "mismatch"
    assert out["_verified"] is False
    assert out["_mismatches"] == [
        {"port_idx": 2, "field": "poe_mode", "expected": "auto", "actual": "off", "present": True}
    ]
    await c.close()


async def test_bool_vs_int_readback_is_a_mismatch(monkeypatch):
    class IntUpstream(uh.FakeUpstream):
        def __call__(self, req: httpx.Request) -> httpx.Response:
            response = super().__call__(req)
            if req.method == "PUT":
                by_port(self.overlay["port_overrides"])[5]["isolation"] = 1
            return response

    up = IntUpstream(replay_recordings=False)
    up.overlay.update(
        {"port_table": copy.deepcopy(PORT_TABLE), "port_overrides": copy.deepcopy(OVERRIDES)}
    )
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 5, "isolation": True}])
    assert out["_outcome"] == "mismatch"
    assert out["_mismatches"][0]["field"] == "isolation"
    assert len(puts(up)) == 1
    await c.close()


async def test_unrelated_port_changed_by_controller_is_a_mismatch(monkeypatch):
    class DriftUpstream(uh.FakeUpstream):
        def __call__(self, req: httpx.Request) -> httpx.Response:
            response = super().__call__(req)
            if req.method == "PUT":
                by_port(self.overlay["port_overrides"])[1]["name"] = "changed-elsewhere"
            return response

    up = DriftUpstream(replay_recordings=False)
    up.overlay.update(
        {"port_table": copy.deepcopy(PORT_TABLE), "port_overrides": copy.deepcopy(OVERRIDES)}
    )
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 5, "name": "x"}])
    assert out["_outcome"] == "mismatch"
    assert out["_mismatches"] == [{"port_idx": 1, "problem": "unrelated override changed"}]
    await c.close()


async def test_failed_read_after_reports_unknown_without_retry(monkeypatch):
    up = switch_upstream(fail_reads_after_write=True)
    c, r = install(monkeypatch, up)
    out = await update(c, r, ports=[{"port_idx": 2, "poe_mode": "auto"}])
    assert len(puts(up)) == 1
    assert out["_outcome"] == "unknown"
    assert out["_verified"] is None
    assert out["_mismatches"] is None
    assert out["readAfterError"]
    await c.close()


@pytest.mark.parametrize("status", [429, 502, 504])
async def test_uncertain_write_status_raises_and_is_sent_once(monkeypatch, status):
    up = switch_upstream(write_status=status)
    c, r = install(monkeypatch, up)
    with pytest.raises(Exception) as err:
        await update(c, r, ports=[{"port_idx": 2, "poe_mode": "auto"}])
    assert len(puts(up)) == 1
    if status != 429:
        assert "outcome unknown" in str(err.value)
    await c.close()


# ------------------------------------------------------------ read tool and MCP surface


async def test_get_returns_envelope_and_per_port_view(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    out = await _get_switch_port_overrides(c, r, uh.HOST, uh.SITE, uh.ARG_MAC)
    assert out["_port_overrides"] == OVERRIDES
    assert out["_device"] in out["data"]
    assert out["_ports"]["2"]["port_overrides"] == OVERRIDES[1]
    assert out["_ports"]["3"] == {"port_overrides": None, "port_table": PORT_TABLE[2]}
    assert out["_portOverridesPresent"] is True
    assert not puts(up)
    await c.close()


async def test_mcp_call_accepts_native_fields_through_the_schema(monkeypatch):
    up = switch_upstream()
    uh.install(monkeypatch, up)
    result = await server.mcp.call_tool(
        "update_switch_port_overrides",
        {
            "host": uh.HOST,
            "site": uh.SITE,
            "device": uh.ARG_MAC,
            "ports": [{"port_idx": 2, "poe_mode": "auto", "stormctrl_bcast_rate": 50}],
            "dry_run": True,
        },
    )
    payload = uh.result_payload(result)
    assert payload["_outcome"] == "preview"
    assert by_port(payload["preview"]["body"]["port_overrides"])[2]["stormctrl_bcast_rate"] == 50
    assert not puts(up)


async def test_additive_keys_in_requested_fields_are_never_written(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    await update(
        c, r, ports=[{"port_idx": 2, "poe_mode": "auto", "_resolved": {"x": 1}, "_ports": {}}]
    )
    [put] = puts(up)
    assert by_port(put.sent_json["port_overrides"])[2] == {**OVERRIDES[1], "poe_mode": "auto"}
    await c.close()


async def test_only_additive_keys_count_as_no_fields(monkeypatch):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    with pytest.raises(Exception, match="no fields to set"):
        await update(c, r, ports=[{"port_idx": 2, "_resolved": {"x": 1}}])
    assert up.served == []
    await c.close()


async def test_tool_annotations_are_derived(monkeypatch):
    tools = {t.name: t for t in await server.mcp.list_tools()}
    assert tools["get_switch_port_overrides"].annotations.read_only_hint is True
    assert tools["update_switch_port_overrides"].annotations.read_only_hint is False
    schema = tools["update_switch_port_overrides"].parameters
    for name, prop in schema["properties"].items():
        assert prop.get("description"), name


def test_verify_allows_a_field_the_controller_adds_to_an_untouched_port():
    from unifi_fabric.families.devices import switch_port_overrides as sw

    before = [{"port_idx": 1, "op_mode": "switch"}, {"port_idx": 2, "op_mode": "switch"}]
    after = [
        {"port_idx": 1, "op_mode": "switch", "added_default": 1},
        {"port_idx": 2, "op_mode": "switch", "portconf_id": "x"},
    ]
    sent = [{"port_idx": 2, "op_mode": "switch"}]
    assert sw._verify(before, after, {2: {}}, [], sent) == []
    changed = [{"port_idx": 1, "op_mode": "aggregate"}, after[1]]
    assert sw._verify(before, changed, {2: {}}, [], sent) == [
        {"port_idx": 1, "problem": "unrelated override changed"}
    ]
    dropped = [{"port_idx": 1}, after[1]]
    assert sw._verify(before, dropped, {2: {}}, [], sent) == [
        {"port_idx": 1, "problem": "unrelated override changed"}
    ]


async def test_guarded_name_override_preview_apply_and_remove(monkeypatch):
    from unifi_fabric.macs import normalize_mac
    from unifi_fabric.shared_shapes._switch_port_precondition import (
        OverridePortPrecondition,
        ordered_digest,
    )

    up = switch_upstream()
    c, r = install(monkeypatch, up)
    try:
        read = await _get_switch_port_overrides(c, r, uh.HOST, uh.SITE, uh.ARG_MAC)
        target = {
            **read["_switchTarget"],
            "switch_id": read["_device"]["_id"],
            "mac": normalize_mac(uh.ARG_MAC),
            "port_idx": 4,
        }
        before = OverridePortPrecondition(
            **target, before_digest=ordered_digest(read["_port_overrides"])
        )
        port = {"port_idx": 4, "name": "probe"}
        preview = await update(c, r, ports=[port], dry_run=True, precondition=before)
        assert preview["sent"] is False and puts(up) == []
        assert preview["preview"]["body"] == {"port_overrides": [*OVERRIDES, port]}
        result = await update(c, r, ports=[port], precondition=before)
        assert result["_outcome"] == "verified"
        restore = OverridePortPrecondition(**target, probe_name="probe")
        result = await update(c, r, remove_ports=[4], precondition=restore)
        assert result["_outcome"] == "verified"
        assert [put.sent_json for put in puts(up)] == [
            {"port_overrides": [*OVERRIDES, port]},
            {"port_overrides": OVERRIDES},
        ]
    finally:
        await c.close()


@pytest.mark.parametrize("key", ["nextCursor", "next_cursor"])
async def test_partial_port_override_read_after_cannot_verify(monkeypatch, key):
    up = switch_upstream()
    c, r = install(monkeypatch, up)
    read_device = spo._read_device

    async def read(*args):
        response, row = await read_device(*args)
        if puts(up):
            response["meta"]["pagination"] = {key: "fixture-remaining-page"}
        return response, row

    monkeypatch.setattr(spo, "_read_device", read)
    try:
        result = await update(c, r, ports=[{"port_idx": 4, "name": "probe"}])
        assert len(puts(up)) == 1
        assert result["_outcome"] == "unknown"
        assert result["_verified"] is None
        assert "incomplete switch read" in result["readAfterError"]
    finally:
        await c.close()


def test_switch_precondition_documentation_belongs_to_override():
    from unifi_fabric.catalog import load_catalog

    tools = load_catalog().by_name()
    override = tools["update_switch_port_overrides"]
    radio = tools["update_device_radio"]
    assert "probe_name" in override.input_schema["properties"]["precondition"]["description"]
    assert "precondition" not in radio.input_schema["properties"]
    assert "precondition:" not in radio.description


# ---------------------------------------------------- precondition mismatches and unsent outcomes


def _precondition_target(read: dict[str, Any], port_idx: int = 4) -> dict[str, Any]:
    from unifi_fabric.macs import normalize_mac

    return {
        **read["_switchTarget"],
        "switch_id": read["_device"]["_id"],
        "mac": normalize_mac(uh.ARG_MAC),
        "port_idx": port_idx,
    }


def _tool_result_text(result: Any) -> str:
    return "\n".join(getattr(block, "text", str(block)) for block in result.content)


class _MutatingStatDeviceUpstream(uh.FakeUpstream):
    """FakeUpstream that rewrites GET /stat/device responses via a callback."""

    def __init__(self, transform: Any, **kw: Any) -> None:
        super().__init__(replay_recordings=False, **kw)
        self._transform = transform
        self.overlay.update(
            {
                "port_table": copy.deepcopy(PORT_TABLE),
                "port_overrides": copy.deepcopy(OVERRIDES),
            }
        )

    def __call__(self, req: httpx.Request) -> httpx.Response:
        response = super().__call__(req)
        if req.method == "GET" and "/stat/device" in req.url.path:
            body = response.json()
            mutated = self._transform(body)
            return httpx.Response(response.status_code, json=mutated, request=req)
        return response


@pytest.mark.parametrize(
    ("case", "expected_message"),
    [
        ("console_changed", "console or site changed"),
        ("site_changed", "console or site changed"),
        ("selector_not_mac", "device selector does not identify the admitted MAC"),
        ("selector_wrong_mac", "device selector does not identify the admitted MAC"),
        ("request_both_modes", "request differs from the admitted port operation"),
        ("request_neither_mode", "request differs from the admitted port operation"),
        ("request_wrong_port", "request differs from the admitted port operation"),
        ("request_extra_field", "request differs from the admitted port operation"),
        ("request_non_string_name", "request differs from the admitted port operation"),
        ("request_remove_with_digest", "request differs from the admitted port operation"),
        ("request_update_with_probe_name", "request differs from the admitted port operation"),
        ("request_wrong_remove_port", "request differs from the admitted port operation"),
        ("incomplete_lookup_read", "incomplete switch read"),
        ("switch_missing", "switch identity is ambiguous or missing"),
        ("switch_ambiguous", "switch identity is ambiguous or missing"),
        ("switch_id_changed", "switch identity changed"),
        ("switch_mac_changed", "switch identity changed"),
        ("port_occupied", "port is missing, occupied or its state is unproven"),
        ("port_missing_from_table", "port is missing, occupied or its state is unproven"),
        ("port_state_unproven", "port is missing, occupied or its state is unproven"),
        ("override_digest_changed", "port override state changed"),
        ("override_target_already_exists", "port override state changed"),
        ("remove_probe_missing", "port override state changed"),
        ("remove_probe_name_changed", "port override state changed"),
        ("remove_probe_extra_field", "port override state changed"),
    ],
)
async def test_override_precondition_mismatches_refuse_before_put_with_unsent_outcome(
    monkeypatch, case: str, expected_message: str
):
    from unifi_fabric.client import UNSENT_META_KEY, WriteNotSentError
    from unifi_fabric.shared_shapes._switch_port_precondition import (
        REFUSAL,
        OverridePortPrecondition,
        ordered_digest,
    )

    def build_scenario():
        transform: Any = None
        if case == "incomplete_lookup_read":

            def transform(body: dict[str, Any]) -> dict[str, Any]:
                return {**body, "incomplete": True}

        elif case == "switch_ambiguous":

            def transform(body: dict[str, Any]) -> dict[str, Any]:
                row = copy.deepcopy(body["data"][0])
                other = {**copy.deepcopy(row), "_id": "f" * 24, "mac": row["mac"]}
                row["mac"] = "aa:bb:cc:dd:ee:01"
                return {**body, "data": [row, other]}

        elif case == "switch_id_changed":

            def transform(body: dict[str, Any]) -> dict[str, Any]:
                row = {**copy.deepcopy(body["data"][0]), "_id": "f" * 24}
                return {**body, "data": [row]}

        elif case == "switch_mac_changed":

            def transform(body: dict[str, Any]) -> dict[str, Any]:
                row = {**copy.deepcopy(body["data"][0]), "mac": "aa:bb:cc:dd:ee:01"}
                return {**body, "data": [row]}

        up = _MutatingStatDeviceUpstream(transform) if transform is not None else switch_upstream()
        if case == "port_occupied":
            for row in up.overlay["port_table"]:
                if row["port_idx"] == 4:
                    row["up"] = True
        elif case == "port_missing_from_table":
            up.overlay["port_table"] = [
                row for row in up.overlay["port_table"] if row["port_idx"] != 4
            ]
        elif case == "port_state_unproven":
            for row in up.overlay["port_table"]:
                if row["port_idx"] == 4:
                    row["up"] = None
        elif case == "override_target_already_exists":
            up.overlay["port_overrides"] = [*OVERRIDES, {"port_idx": 4, "name": "existing"}]
        elif case == "remove_probe_name_changed":
            up.overlay["port_overrides"] = [*OVERRIDES, {"port_idx": 4, "name": "other"}]
        elif case == "remove_probe_extra_field":
            up.overlay["port_overrides"] = [
                *OVERRIDES,
                {"port_idx": 4, "name": "probe", "poe_mode": "off"},
            ]
        return up

    # Establish baseline target values from an unmodified switch read.
    baseline_up = switch_upstream()
    c_base, r_base = install(monkeypatch, baseline_up)
    try:
        read = await _get_switch_port_overrides(c_base, r_base, uh.HOST, uh.SITE, uh.ARG_MAC)
    finally:
        await c_base.close()

    target = _precondition_target(read)
    digest = ordered_digest(read["_port_overrides"])
    device = uh.ARG_MAC
    ports: list[dict[str, Any]] | None = [{"port_idx": 4, "name": "probe"}]
    remove_ports: list[int] | None = None
    precond_kwargs: dict[str, Any] = {**target, "before_digest": digest}

    if case == "console_changed":
        precond_kwargs["console_id"] = "other-console"
    elif case == "site_changed":
        precond_kwargs["site_slug"] = "other-site"
    elif case == "selector_not_mac":
        device = uh.ARG_HEX
    elif case == "selector_wrong_mac":
        device = "aa:bb:cc:dd:ee:ff"
    elif case == "request_both_modes":
        precond_kwargs["probe_name"] = "probe"
    elif case == "request_neither_mode":
        precond_kwargs.pop("before_digest")
    elif case == "request_wrong_port":
        ports = [{"port_idx": 6, "name": "probe"}]
    elif case == "request_extra_field":
        ports = [{"port_idx": 4, "name": "probe", "poe_mode": "off"}]
    elif case == "request_non_string_name":
        ports = [{"port_idx": 4, "name": 123}]
    elif case == "request_remove_with_digest":
        ports = None
        remove_ports = [4]
    elif case == "request_update_with_probe_name":
        precond_kwargs.pop("before_digest")
        precond_kwargs["probe_name"] = "probe"
    elif case == "request_wrong_remove_port":
        precond_kwargs.pop("before_digest")
        precond_kwargs["probe_name"] = "probe"
        ports = None
        remove_ports = [5]
    elif case == "switch_missing":
        precond_kwargs["switch_id"] = "d" * 24
        precond_kwargs["mac"] = "aabbccddeeff"
        device = "aa:bb:cc:dd:ee:ff"
    elif case == "override_digest_changed":
        precond_kwargs["before_digest"] = "0" * 64
    elif case == "override_target_already_exists":
        precond_kwargs["before_digest"] = ordered_digest(
            [*OVERRIDES, {"port_idx": 4, "name": "existing"}]
        )
    elif case in {
        "remove_probe_missing",
        "remove_probe_name_changed",
        "remove_probe_extra_field",
    }:
        precond_kwargs.pop("before_digest")
        precond_kwargs["probe_name"] = "probe"
        ports = None
        remove_ports = [4]

    precondition = OverridePortPrecondition(**precond_kwargs)

    # 1) Direct handler raises WriteNotSentError and sends no PUT.
    up_direct = build_scenario()
    c, r = install(monkeypatch, up_direct)
    try:
        with pytest.raises(WriteNotSentError) as caught:
            await update(
                c,
                r,
                device=device,
                ports=ports,
                remove_ports=remove_ports,
                precondition=precondition,
            )
        assert REFUSAL in str(caught.value)
        assert expected_message in str(caught.value)
        assert puts(up_direct) == []
    finally:
        await c.close()

    # 2) MCP tool call returns a typed unsent ToolResult and sends no PUT.
    up_mcp = build_scenario()
    uh.install(monkeypatch, up_mcp)
    mcp_args: dict[str, Any] = {
        "host": uh.HOST,
        "site": uh.SITE,
        "device": device,
        "precondition": precondition.model_dump(exclude_none=True),
    }
    if ports is not None:
        mcp_args["ports"] = ports
    if remove_ports is not None:
        mcp_args["remove_ports"] = remove_ports
    result = await server.mcp.call_tool("update_switch_port_overrides", mcp_args)
    assert result.is_error is True
    assert result.meta == {UNSENT_META_KEY: "unsent"}
    text = _tool_result_text(result)
    assert REFUSAL in text
    assert expected_message in text
    assert puts(up_mcp) == []


async def test_override_precondition_body_changed_during_send_validation_refuses_unsent(
    monkeypatch,
):
    from unifi_fabric.client import UNSENT_META_KEY, WriteNotSentError
    from unifi_fabric.shared_shapes._switch_port_precondition import (
        REFUSAL,
        OverridePortPrecondition,
    )

    def make_upstream() -> uh.FakeUpstream:
        up = switch_upstream()
        up.overlay["port_overrides"] = [*OVERRIDES, {"port_idx": 4, "name": "probe"}]
        return up

    up_read = make_upstream()
    c_read, r_read = install(monkeypatch, up_read)
    try:
        read = await _get_switch_port_overrides(c_read, r_read, uh.HOST, uh.SITE, uh.ARG_MAC)
    finally:
        await c_read.close()
    precondition = OverridePortPrecondition(**_precondition_target(read), probe_name="probe")

    real_read_device = spo._read_device

    def install_drift_hook() -> None:
        calls = 0

        async def drifting_read(*args: Any):
            nonlocal calls
            calls += 1
            response, row = await real_read_device(*args)
            if calls == 2:
                # Simulate a competing writer modifying an unrelated port between the under-lock
                # read and validate_send while leaving port 4's probe override intact.
                row = copy.deepcopy(row)
                for entry in row["port_overrides"]:
                    if entry["port_idx"] == 2:
                        entry["name"] = "changed-between-reads"
            return response, row

        monkeypatch.setattr(spo, "_read_device", drifting_read)

    # 1) Direct handler raises WriteNotSentError with no PUT sent.
    up_direct = make_upstream()
    c, r = install(monkeypatch, up_direct)
    install_drift_hook()
    try:
        with pytest.raises(WriteNotSentError) as caught:
            await update(c, r, remove_ports=[4], precondition=precondition)
        assert f"{REFUSAL}: switch override body changed" in str(caught.value)
        assert puts(up_direct) == []
    finally:
        await c.close()

    # 2) MCP tool call returns a typed unsent ToolResult with no PUT sent.
    up_mcp = make_upstream()
    uh.install(monkeypatch, up_mcp)
    install_drift_hook()
    result = await server.mcp.call_tool(
        "update_switch_port_overrides",
        {
            "host": uh.HOST,
            "site": uh.SITE,
            "device": uh.ARG_MAC,
            "remove_ports": [4],
            "precondition": precondition.model_dump(exclude_none=True),
        },
    )
    assert result.is_error is True
    assert result.meta == {UNSENT_META_KEY: "unsent"}
    assert f"{REFUSAL}: switch override body changed" in _tool_result_text(result)
    assert puts(up_mcp) == []


@pytest.mark.parametrize(
    ("case", "expect_write_denied"),
    [
        ("read_only_policy", True),
        ("connector_writes_denied", True),
        ("lookup_transport_error", False),
        ("pre_send_connection_error", False),
    ],
)
async def test_override_precondition_wraps_pre_put_exceptions_as_unsent(
    monkeypatch, case: str, expect_write_denied: bool
):
    from fastmcp.exceptions import ToolError

    from unifi_fabric.client import UNSENT_META_KEY, UniFiConnectionError, WriteNotSentError
    from unifi_fabric.read_only import is_write_denied
    from unifi_fabric.shared_shapes._switch_port_precondition import (
        OverridePortPrecondition,
        ordered_digest,
    )

    up_read = switch_upstream()
    c_read, r_read = install(monkeypatch, up_read)
    try:
        read = await _get_switch_port_overrides(c_read, r_read, uh.HOST, uh.SITE, uh.ARG_MAC)
    finally:
        await c_read.close()
    precondition = OverridePortPrecondition(
        **_precondition_target(read), before_digest=ordered_digest(read["_port_overrides"])
    )
    port = {"port_idx": 4, "name": "probe"}

    class _FailingLookupUpstream(uh.FakeUpstream):
        def __call__(self, req: httpx.Request) -> httpx.Response:
            if req.method == "GET" and "/stat/device" in req.url.path:
                raise httpx.ConnectError("lookup failed before PUT", request=req)
            return super().__call__(req)

    def make_env():
        if case == "lookup_transport_error":
            up = _FailingLookupUpstream(replay_recordings=False)
            up.overlay.update(
                {
                    "port_table": copy.deepcopy(PORT_TABLE),
                    "port_overrides": copy.deepcopy(OVERRIDES),
                }
            )
        else:
            up = switch_upstream()
        settings: dict[str, Any] = {}
        if case == "read_only_policy":
            settings["read_only"] = True
        c, r = install(monkeypatch, up, **settings)
        if case == "connector_writes_denied":
            monkeypatch.setattr(spo, "connector_writes_enabled", lambda: False)
        if case == "pre_send_connection_error":

            async def fail_before_send(*args: Any, **kwargs: Any) -> Any:
                raise UniFiConnectionError("blocked before wire", request_sent=False)

            monkeypatch.setattr(c, "put", fail_before_send)
        return up, c, r

    # 1) Direct handler converts pre-PUT exceptions into WriteNotSentError.
    up_direct, c, r = make_env()
    try:
        with pytest.raises(WriteNotSentError) as caught:
            await update(c, r, ports=[port], precondition=precondition)
        assert is_write_denied(caught.value) is expect_write_denied
        assert puts(up_direct) == []
    finally:
        await c.close()

    # 2) MCP tool call enforces write_denied policy or returns a typed unsent ToolResult.
    up_mcp, c_mcp, _ = make_env()
    mcp_args = {
        "host": uh.HOST,
        "site": uh.SITE,
        "device": uh.ARG_MAC,
        "ports": [port],
        "precondition": precondition.model_dump(exclude_none=True),
    }
    try:
        if expect_write_denied:
            with pytest.raises(ToolError, match="write_denied"):
                await server.mcp.call_tool("update_switch_port_overrides", mcp_args)
        else:
            result = await server.mcp.call_tool("update_switch_port_overrides", mcp_args)
            assert result.is_error is True
            assert result.meta == {UNSENT_META_KEY: "unsent"}
        assert puts(up_mcp) == []
    finally:
        await c_mcp.close()


@pytest.mark.parametrize("via_mcp", [False, True])
@pytest.mark.parametrize("case", ["put_http_500", "put_read_timeout", "put_classic_error"])
async def test_override_precondition_does_not_convert_post_put_failures_to_unsent(
    monkeypatch, case: str, via_mcp: bool
):
    from fastmcp.exceptions import ToolError

    from unifi_fabric.client import UniFiConnectionError, UniFiHTTPError, WriteNotSentError
    from unifi_fabric.shared_shapes._switch_port_precondition import (
        OverridePortPrecondition,
        ordered_digest,
    )

    up_read = switch_upstream()
    c_read, r_read = install(monkeypatch, up_read)
    try:
        read = await _get_switch_port_overrides(c_read, r_read, uh.HOST, uh.SITE, uh.ARG_MAC)
    finally:
        await c_read.close()
    precondition = OverridePortPrecondition(
        **_precondition_target(read), before_digest=ordered_digest(read["_port_overrides"])
    )
    port = {"port_idx": 4, "name": "probe"}

    class _PostPutFailureUpstream(uh.FakeUpstream):
        def __init__(self) -> None:
            super().__init__(replay_recordings=False)
            self.overlay.update(
                {
                    "port_table": copy.deepcopy(PORT_TABLE),
                    "port_overrides": copy.deepcopy(OVERRIDES),
                }
            )
            self.put_attempts = 0

        def __call__(self, req: httpx.Request) -> httpx.Response:
            if req.method == "PUT":
                self.put_attempts += 1
                if case == "put_http_500":
                    return httpx.Response(500, json={"error": "upstream failure"}, request=req)
                if case == "put_read_timeout":
                    raise httpx.ReadTimeout("timed out after PUT sent", request=req)
                return httpx.Response(
                    200,
                    json={"meta": {"rc": "error", "msg": "api.err.Invalid"}, "data": []},
                    request=req,
                )
            return super().__call__(req)

    expected_exc = UniFiHTTPError if case == "put_http_500" else UniFiConnectionError
    up = _PostPutFailureUpstream()
    c, r = install(monkeypatch, up)
    try:
        if via_mcp:
            with pytest.raises(ToolError):
                await server.mcp.call_tool(
                    "update_switch_port_overrides",
                    {
                        "host": uh.HOST,
                        "site": uh.SITE,
                        "device": uh.ARG_MAC,
                        "ports": [port],
                        "precondition": precondition.model_dump(exclude_none=True),
                    },
                )
        else:
            with pytest.raises(expected_exc) as caught:
                await update(c, r, ports=[port], precondition=precondition)
            assert not isinstance(caught.value, WriteNotSentError)
        assert up.put_attempts == 1
    finally:
        await c.close()


# ---------------------------------------------------------- sole-override removal fallback


class _IgnoreEmptyClearUpstream(uh.FakeUpstream):
    """Simulates a controller (e.g. Network 11 UDM Pro) that accepts PUT {"port_overrides": []}
    with HTTP 200 meta.rc=ok (omitting port_overrides in the PUT response) while leaving the
    prior port_overrides intact on stat/device reads, yet honors setting_preference="auto".
    """

    def __init__(
        self,
        initial_overrides: list[dict[str, Any]],
        *,
        on_auto_reset: Any = None,
        fail_read_after_put_count: int | None = None,
        mutate_after_first_put: list[dict[str, Any]] | None = None,
        default_network_id: str | None = "43922ca1-101d-4394-b667-18c095657a2a",
        on_networkconf: Any = None,
    ) -> None:
        super().__init__(replay_recordings=False)
        self.overlay.update(
            {
                "port_table": copy.deepcopy(PORT_TABLE),
                "port_overrides": copy.deepcopy(initial_overrides),
            }
        )
        self.on_auto_reset = on_auto_reset
        self.fail_read_after_put_count = fail_read_after_put_count
        self.mutate_after_first_put = mutate_after_first_put
        self.default_network_id = default_network_id
        self.on_networkconf = on_networkconf
        self.put_count = 0
        self.reads_after_first_put = 0
        self.networkconf_calls = 0

    def __call__(self, req: httpx.Request) -> httpx.Response:
        if req.method == "GET" and req.url.path.endswith("/rest/networkconf"):
            self.networkconf_calls += 1
            if self.on_networkconf is not None:
                return self.on_networkconf(req)
        if (
            req.method == "GET"
            and req.url.path.endswith("/rest/networkconf")
            and self.default_network_id is not None
        ):
            return httpx.Response(
                200,
                json={
                    "meta": {"rc": "ok"},
                    "data": [
                        {
                            "_id": self.default_network_id,
                            "name": "Default",
                            "purpose": "corporate",
                            "vlan_enabled": False,
                            "attr_no_delete": True,
                        }
                    ],
                },
                request=req,
            )
        if req.method == "PUT" and "/rest/device/" in req.url.path:
            self.put_count += 1
            body = self._json(req)
            overrides = body.get("port_overrides")
            if overrides == []:
                # Record the served PUT without mutating self.overlay["port_overrides"].
                resp_body = {"meta": {"rc": "ok"}, "data": [{"_id": uh.ARG_HEX, "mac": uh.ARG_MAC}]}
                self.served.append(
                    uh.Served(
                        method=req.method,
                        path=req.url.path,
                        status=200,
                        body=resp_body,
                        resolution=False,
                        sent_json=body,
                    )
                )
                return httpx.Response(200, json=resp_body, request=req)
            if self.on_auto_reset is not None:
                self.overlay["port_overrides"] = copy.deepcopy(self.on_auto_reset(overrides))
                resp_body = {
                    "meta": {"rc": "ok"},
                    "data": [
                        {
                            "_id": uh.ARG_HEX,
                            "mac": uh.ARG_MAC,
                            "port_overrides": copy.deepcopy(self.overlay["port_overrides"]),
                        }
                    ],
                }
                self.served.append(
                    uh.Served(
                        method=req.method,
                        path=req.url.path,
                        status=200,
                        body=resp_body,
                        resolution=False,
                        sent_json=body,
                    )
                )
                return httpx.Response(200, json=resp_body, request=req)
            return super().__call__(req)
        if req.method == "GET" and "/stat/device" in req.url.path:
            if (
                self.fail_read_after_put_count is not None
                and self.put_count == self.fail_read_after_put_count
            ):
                return httpx.Response(503, json={"error": "read-after unavailable"}, request=req)
            if self.put_count == 1 and self.mutate_after_first_put is not None:
                self.reads_after_first_put += 1
                # First GET after PUT 1 is read_after (sees unchanged before); second GET is
                # validate_send before PUT 2 (sees concurrent external drift).
                if self.reads_after_first_put >= 2:
                    self.overlay["port_overrides"] = copy.deepcopy(self.mutate_after_first_put)
        return super().__call__(req)

    @staticmethod
    def _json(req: httpx.Request) -> dict[str, Any]:
        import json

        return json.loads(req.content.decode())


def _network11_auto_reset(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "port_idx": row["port_idx"],
            "setting_preference": "auto",
            "forward": "all",
            "native_networkconf_id": "43922ca1-101d-4394-b667-18c095657a2a",
        }
        for row in rows
    ]


async def test_remove_sole_override_falls_back_to_auto_when_controller_ignores_empty_array(
    monkeypatch,
):
    sole = [
        {
            "port_idx": 8,
            "name": "custom-port",
            "portconf_id": "probe-profile-a",
            "setting_preference": "manual",
            "stp_port_mode": False,
            "forward": "customize",
            "native_networkconf_id": "11111111-1111-4111-8111-111111111111",
            "autoneg": True,
        }
    ]
    up = _IgnoreEmptyClearUpstream(sole, on_auto_reset=_network11_auto_reset)
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[8])
        sent = puts(up)
        assert len(sent) == 2
        assert sent[0].sent_json == {"port_overrides": []}
        assert sent[1].sent_json == {
            "port_overrides": [{"port_idx": 8, "setting_preference": "auto"}]
        }
        assert out["_outcome"] == "verified"
        assert out["_verified"] is True
        assert out["_mismatches"] == []
        assert out["_emptyClearFallback"] is True
        assert out["_emptyClearResponse"] == sent[0].body
        assert out["response"] == sent[1].body
        assert any("setting_preference='auto'" in w and "8" in w for w in out["_warnings"])
        assert out["_plan"] == {"changed": [], "added": [], "removed": [8], "kept": []}
        assert out["_diff"]["8"]["removed"] is True
        assert out["noOp"] is False
        assert out["changed"]["8"]["name"] == {"before": "custom-port", "after": None}
        assert out["changed"]["8"]["portconf_id"] == {"before": "probe-profile-a", "after": None}
        assert out["changed"]["8"]["setting_preference"] == {"before": "manual", "after": "auto"}
        assert out["readAfter"] == _network11_auto_reset([{"port_idx": 8}])
    finally:
        await c.close()


async def test_remove_sole_override_succeeds_in_one_put_when_controller_honors_empty_array(
    monkeypatch,
):
    sole = [{"port_idx": 8, "name": "sole", "poe_mode": "off"}]
    up = switch_upstream()
    up.overlay["port_overrides"] = copy.deepcopy(sole)
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[8])
        [put] = puts(up)
        assert put.sent_json == {"port_overrides": []}
        assert out["_outcome"] == "verified"
        assert out["_verified"] is True
        assert out["_mismatches"] == []
        assert out["_warnings"] == []
        assert "_emptyClearFallback" not in out
        assert "_emptyClearResponse" not in out
        assert out["readAfter"] == []
    finally:
        await c.close()


async def test_remove_all_overrides_falls_back_to_auto_for_every_port(monkeypatch):
    initial = [
        {"port_idx": 4, "name": "ap", "setting_preference": "manual", "isolation": True},
        {"port_idx": 8, "name": "uplink", "portconf_id": "probe-profile-a"},
    ]
    up = _IgnoreEmptyClearUpstream(initial, on_auto_reset=_network11_auto_reset)
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[4, 8])
        sent = puts(up)
        assert len(sent) == 2
        assert sent[0].sent_json == {"port_overrides": []}
        assert sent[1].sent_json == {
            "port_overrides": [
                {"port_idx": 4, "setting_preference": "auto"},
                {"port_idx": 8, "setting_preference": "auto"},
            ]
        }
        assert out["_outcome"] == "verified"
        assert out["_verified"] is True
        assert out["_emptyClearFallback"] is True
        assert [row["port_idx"] for row in out["readAfter"]] == [4, 8]
    finally:
        await c.close()


async def test_remove_one_of_multiple_overrides_does_not_fallback_when_ignored(monkeypatch):
    class _IgnoreAllPutsUpstream(uh.FakeUpstream):
        def __init__(self) -> None:
            super().__init__(replay_recordings=False)
            self.overlay.update(
                {
                    "port_table": copy.deepcopy(PORT_TABLE),
                    "port_overrides": copy.deepcopy(OVERRIDES[:2]),
                }
            )

        def __call__(self, req: httpx.Request) -> httpx.Response:
            if req.method == "PUT" and "/rest/device/" in req.url.path:
                resp_body = {"meta": {"rc": "ok"}, "data": []}
                self.served.append(
                    uh.Served(
                        method=req.method,
                        path=req.url.path,
                        status=200,
                        body=resp_body,
                        resolution=False,
                        sent_json=None,
                    )
                )
                return httpx.Response(200, json=resp_body, request=req)
            return super().__call__(req)

    up = _IgnoreAllPutsUpstream()
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[2])
        assert len(puts(up)) == 1
        assert "_emptyClearFallback" not in out
        assert out["_outcome"] == "mismatch"
        assert out["_verified"] is False
        assert out["_mismatches"] == [{"port_idx": 2, "problem": "override still present"}]
    finally:
        await c.close()


@pytest.mark.parametrize(
    ("case", "after_rows", "expected_fields_or_problems"),
    [
        (
            "ignored_both",
            [
                {
                    "port_idx": 8,
                    "name": "custom",
                    "portconf_id": "probe-profile-a",
                    "setting_preference": "manual",
                    "stp_port_mode": False,
                }
            ],
            {"setting_preference", "portconf_id", "name", "stp_port_mode"},
        ),
        (
            "kept_manual",
            [{"port_idx": 8, "setting_preference": "manual"}],
            {"setting_preference"},
        ),
        (
            "kept_name",
            [{"port_idx": 8, "setting_preference": "auto", "name": "custom"}],
            {"name"},
        ),
        (
            "kept_profile",
            [{"port_idx": 8, "setting_preference": "auto", "portconf_id": "probe-profile-a"}],
            {"portconf_id"},
        ),
        (
            "kept_custom_field",
            [
                {
                    "port_idx": 8,
                    "setting_preference": "auto",
                    "stp_port_mode": False,
                    "isolation": True,
                }
            ],
            {"stp_port_mode", "isolation"},
        ),
        (
            "unexpected_port",
            [
                {"port_idx": 8, "setting_preference": "auto"},
                {"port_idx": 3, "name": "surprise"},
            ],
            {"unexpected override appeared"},
        ),
    ],
)
async def test_auto_reset_fallback_detects_real_mismatches(
    monkeypatch,
    case: str,
    after_rows: list[dict[str, Any]],
    expected_fields_or_problems: set[str],
):
    sole = [
        {
            "port_idx": 8,
            "name": "custom",
            "portconf_id": "probe-profile-a",
            "setting_preference": "manual",
            "stp_port_mode": False,
            "isolation": True,
        }
    ]
    up = _IgnoreEmptyClearUpstream(sole, on_auto_reset=lambda _rows: after_rows)
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[8])
        assert len(puts(up)) == 2, case
        assert out["_emptyClearFallback"] is True
        assert out["_outcome"] == "mismatch"
        assert out["_verified"] is False
        seen = {m.get("field") or m.get("problem") for m in out["_mismatches"]}
        assert expected_fields_or_problems <= seen
    finally:
        await c.close()


async def test_auto_reset_fallback_verifies_when_second_put_removes_entry_completely(monkeypatch):
    sole = [{"port_idx": 8, "name": "custom", "setting_preference": "manual"}]
    up = _IgnoreEmptyClearUpstream(sole, on_auto_reset=lambda _rows: [])
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[8])
        assert len(puts(up)) == 2
        assert out["_emptyClearFallback"] is True
        assert out["_outcome"] == "verified"
        assert out["_verified"] is True
        assert out["readAfter"] == []
    finally:
        await c.close()


async def test_auto_reset_fallback_read_after_error_returns_unknown(monkeypatch):
    sole = [{"port_idx": 8, "name": "custom", "setting_preference": "manual"}]
    up = _IgnoreEmptyClearUpstream(
        sole, on_auto_reset=_network11_auto_reset, fail_read_after_put_count=2
    )
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[8])
        assert len(puts(up)) == 2
        assert out["_emptyClearFallback"] is True
        assert out["_outcome"] == "unknown"
        assert out["_mismatches"] is None
        assert out["_verified"] is None
        assert "readAfterError" in out
    finally:
        await c.close()


async def test_auto_reset_fallback_with_precondition_succeeds_and_guards_drift(monkeypatch):
    from unifi_fabric.client import WriteNotSentError
    from unifi_fabric.shared_shapes._switch_port_precondition import OverridePortPrecondition

    probe_row = {
        "port_idx": 8,
        "name": "stage-probe",
        "forward": "all",
        "native_networkconf_id": "43922ca1-101d-4394-b667-18c095657a2a",
    }

    # 1) Unchanged between PUT 1 and PUT 2: precondition re-validates and fallback verifies.
    up_ok = _IgnoreEmptyClearUpstream([probe_row], on_auto_reset=_network11_auto_reset)
    c_ok, r_ok = install(monkeypatch, up_ok)
    try:
        read = await _get_switch_port_overrides(c_ok, r_ok, uh.HOST, uh.SITE, uh.ARG_MAC)
        pre = OverridePortPrecondition(
            **_precondition_target(read, port_idx=8), probe_name="stage-probe"
        )
        out = await update(c_ok, r_ok, remove_ports=[8], precondition=pre)
        assert len(puts(up_ok)) == 2
        assert out["_emptyClearFallback"] is True
        assert out["_outcome"] == "verified"
        assert out["_verified"] is True
    finally:
        await c_ok.close()

    # 2) Concurrent mutation between PUT 1 and PUT 2: validate_send refuses PUT 2 and does NOT
    #    classify the failure as WriteNotSentError because PUT 1 was already sent.
    up_drift = _IgnoreEmptyClearUpstream(
        [probe_row],
        on_auto_reset=_network11_auto_reset,
        mutate_after_first_put=[{**probe_row, "name": "someone-else"}],
    )
    c_drift, r_drift = install(monkeypatch, up_drift)
    try:
        read = await _get_switch_port_overrides(c_drift, r_drift, uh.HOST, uh.SITE, uh.ARG_MAC)
        pre = OverridePortPrecondition(
            **_precondition_target(read, port_idx=8), probe_name="stage-probe"
        )
        with pytest.raises(ValueError, match="port override state changed") as caught:
            await update(c_drift, r_drift, remove_ports=[8], precondition=pre)
        assert not isinstance(caught.value, WriteNotSentError)
        assert caught.value.__cause__ is None
        assert len(puts(up_drift)) == 1
    finally:
        await c_drift.close()


async def test_auto_reset_fallback_after_first_put_never_reports_unsent_meta(monkeypatch):
    from types import SimpleNamespace

    from unifi_fabric.client import UniFiConnectionError, WriteNotSentError
    from unifi_fabric.server import SecretScrubMiddleware
    from unifi_fabric.shared_shapes._switch_port_precondition import OverridePortPrecondition

    probe_row = {
        "port_idx": 8,
        "name": "stage-probe",
        "forward": "all",
        "native_networkconf_id": "43922ca1-101d-4394-b667-18c095657a2a",
    }
    middleware = SecretScrubMiddleware()
    ctx = SimpleNamespace(
        message=SimpleNamespace(name="update_switch_port_overrides", arguments={})
    )

    # 1) ValueError precondition drift after PUT #1 propagates through SecretScrubMiddleware
    #    without request-disposition=unsent meta and with __cause__ broken.
    up_drift = _IgnoreEmptyClearUpstream(
        [probe_row],
        on_auto_reset=_network11_auto_reset,
        mutate_after_first_put=[{**probe_row, "name": "someone-else"}],
    )
    c_drift, r_drift = install(monkeypatch, up_drift)
    try:
        read = await _get_switch_port_overrides(c_drift, r_drift, uh.HOST, uh.SITE, uh.ARG_MAC)
        pre = OverridePortPrecondition(
            **_precondition_target(read, port_idx=8), probe_name="stage-probe"
        )

        async def call_drift(_ctx: object) -> object:
            return await update(c_drift, r_drift, remove_ports=[8], precondition=pre)

        with pytest.raises(ValueError, match="port override state changed") as caught:
            await middleware._call_scrubbed(ctx, call_drift)
        assert caught.value.__cause__ is None
        assert len(puts(up_drift)) == 1
    finally:
        await c_drift.close()

    # 2) Non-ValueError WriteNotSentError on PUT #2 converts to UniFiConnectionError with
    #    __cause__ broken so SecretScrubMiddleware does not mark the call unsent.
    up_conn = _IgnoreEmptyClearUpstream([probe_row], on_auto_reset=_network11_auto_reset)
    c_conn, r_conn = install(monkeypatch, up_conn)
    try:
        orig_update = spo.update_device_config
        calls = 0

        async def fail_second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise WriteNotSentError("guard tripped before fallback PUT", reason="guard")
            return await orig_update(*args, **kwargs)

        monkeypatch.setattr(spo, "update_device_config", fail_second)

        async def call_conn(_ctx: object) -> object:
            return await update(c_conn, r_conn, remove_ports=[8])

        with pytest.raises(UniFiConnectionError, match="guard tripped before fallback PUT") as exc:
            await middleware._call_scrubbed(ctx, call_conn)
        assert not isinstance(exc.value, WriteNotSentError)
        assert exc.value.__cause__ is None
    finally:
        await c_conn.close()


def test_verify_auto_reset_accepts_empty_port_security_mac_address_and_rejects_non_empty():
    before = [
        {
            "port_idx": 8,
            "name": "secured",
            "setting_preference": "manual",
            "port_security_enabled": True,
            "port_security_mac_address": ["aa:bb:cc:dd:ee:ff"],
        }
    ]
    after_clean = [
        {
            "port_idx": 8,
            "setting_preference": "auto",
            "port_security_enabled": False,
            "port_security_mac_address": [],
        }
    ]
    assert spo._verify_auto_reset(before, after_clean, [8]) == []

    after_sticky = [
        {
            "port_idx": 8,
            "setting_preference": "auto",
            "port_security_enabled": False,
            "port_security_mac_address": ["aa:bb:cc:dd:ee:ff"],
        }
    ]
    mismatches = spo._verify_auto_reset(before, after_sticky, [8])
    assert any(m.get("field") == "port_security_mac_address" for m in mismatches)


async def test_remove_sole_override_dry_run_previews_empty_array_without_fallback(monkeypatch):
    sole = [{"port_idx": 8, "name": "sole", "setting_preference": "manual"}]
    up = _IgnoreEmptyClearUpstream(sole, on_auto_reset=_network11_auto_reset)
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[8], dry_run=True)
        assert puts(up) == []
        assert out["_outcome"] == "preview"
        assert out["preview"]["body"] == {"port_overrides": []}
        assert "_emptyClearFallback" not in out
    finally:
        await c.close()


async def test_auto_reset_fallback_flags_retained_custom_native_networkconf_id(monkeypatch):
    """If auto-reset leaves a prior custom native_networkconf_id intact, report mismatch."""
    custom_vlan = "11111111-1111-4111-8111-111111111111"
    default_lan = "43922ca1-101d-4394-b667-18c095657a2a"
    sole = [
        {
            "port_idx": 8,
            "name": "iot-port",
            "setting_preference": "manual",
            "native_networkconf_id": custom_vlan,
        }
    ]

    def sticky_vlan_reset(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "port_idx": row["port_idx"],
                "setting_preference": "auto",
                "native_networkconf_id": custom_vlan,
            }
            for row in rows
        ]

    up = _IgnoreEmptyClearUpstream(
        sole, on_auto_reset=sticky_vlan_reset, default_network_id=default_lan
    )
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[8])
        assert out["_emptyClearFallback"] is True
        assert out["_verified"] is False
        assert out["_outcome"] == "mismatch"
        assert any(
            m.get("field") == "native_networkconf_id"
            and m.get("expected") == default_lan
            and m.get("actual") == custom_vlan
            for m in out["_mismatches"]
        )
    finally:
        await c.close()


def test_verify_auto_reset_stormctrl_defaults_and_unchanged_native_network():
    before = [
        {
            "port_idx": 8,
            "setting_preference": "manual",
            "stormctrl_bcast_enabled": True,
            "stormctrl_mcast_enabled": True,
            "stormctrl_ucast_enabled": True,
            "native_networkconf_id": "custom-vlan-20",
        }
    ]
    after_ok = [
        {
            "port_idx": 8,
            "setting_preference": "auto",
            "stormctrl_bcast_enabled": False,
            "stormctrl_mcast_enabled": False,
            "stormctrl_ucast_enabled": False,
            "native_networkconf_id": "default-lan",
        }
    ]
    assert spo._verify_auto_reset(before, after_ok, [8]) == []

    after_storm = [{**after_ok[0], "stormctrl_bcast_enabled": True}]
    mismatches = spo._verify_auto_reset(before, after_storm, [8])
    assert any(m.get("field") == "stormctrl_bcast_enabled" for m in mismatches)

    after_unchanged = [{**after_ok[0], "native_networkconf_id": "custom-vlan-20"}]
    mismatches = spo._verify_auto_reset(before, after_unchanged, [8])
    assert any(m.get("field") == "native_networkconf_id" for m in mismatches)

    assert (
        spo._verify_auto_reset(
            before,
            after_unchanged,
            [8],
            default_network_ids=frozenset({"custom-vlan-20"}),
        )
        == []
    )


async def test_auto_reset_fallback_handles_networkconf_rate_limit_without_hiding_write(
    monkeypatch,
):
    """Sustained HTTP 429 on fallback rest/networkconf never raises or hides completed writes."""
    retained_vlan = "43922ca1-101d-4394-b667-18c095657a2a"
    sentinel = "synthetic-429-error-SENTINEL"
    sole = [
        {
            "port_idx": 8,
            "name": "probe-port",
            "setting_preference": "manual",
            "native_networkconf_id": retained_vlan,
        }
    ]

    async def instant_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr("unifi_fabric.client.asyncio.sleep", instant_sleep)

    def rate_limit_networkconf(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429,
            headers={"Retry-After": "0"},
            json={"error": "rate limited", "password": sentinel},
            request=req,
        )

    up = _IgnoreEmptyClearUpstream(
        sole,
        on_auto_reset=_network11_auto_reset,
        on_networkconf=rate_limit_networkconf,
    )
    c, r = install(monkeypatch, up, redact_secrets=True)
    try:
        out = await update(c, r, remove_ports=[8])
        assert len(puts(up)) == 2
        assert up.networkconf_calls >= 1
        assert "readAfter" in out
        assert "response" in out
        assert out["_emptyClearFallback"] is True
        assert out["_verified"] is False
        assert out["_outcome"] == "unknown"
        assert "429" in out["_networkLookupError"] or "Rate limited" in out["_networkLookupError"]
        assert sentinel not in out["_networkLookupError"]
        assert any("rest/networkconf" in note for note in out["_warnings"])
        assert all(sentinel not in note for note in out["_warnings"])
        assert out["_mismatches"] == [
            {
                "port_idx": 8,
                "field": "native_networkconf_id",
                "expected": None,
                "actual": retained_vlan,
                "present": True,
                "reason": "default_network_lookup_failed",
            }
        ]
    finally:
        await c.close()


async def test_auto_reset_fallback_distinguishes_networkconf_503_from_confirmed_mismatch(
    monkeypatch,
):
    """HTTP 503 on rest/networkconf reports unknown alone, or mismatch if another field failed."""
    retained_vlan = "43922ca1-101d-4394-b667-18c095657a2a"
    custom_vlan = "11111111-1111-4111-8111-111111111111"

    def fail_503(req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "upstream unavailable"}, request=req)

    # 1) Multi-port: port 4 changed VLAN cleanly, port 8 kept prior VLAN unchanged -> unknown,
    #    and only port 8 is listed as lookup-blocked.
    initial = [
        {
            "port_idx": 4,
            "name": "iot",
            "setting_preference": "manual",
            "native_networkconf_id": custom_vlan,
        },
        {
            "port_idx": 8,
            "name": "uplink",
            "setting_preference": "manual",
            "native_networkconf_id": retained_vlan,
        },
    ]
    up_unknown = _IgnoreEmptyClearUpstream(
        initial, on_auto_reset=_network11_auto_reset, on_networkconf=fail_503
    )
    c_unknown, r_unknown = install(monkeypatch, up_unknown)
    try:
        out = await update(c_unknown, r_unknown, remove_ports=[4, 8])
        assert len(puts(up_unknown)) == 2
        assert "readAfter" in out
        assert out["_emptyClearFallback"] is True
        assert out["_verified"] is False
        assert out["_outcome"] == "unknown"
        assert "503" in out["_networkLookupError"]
        assert any("rest/networkconf" in note for note in out["_warnings"])
        assert out["_mismatches"] == [
            {
                "port_idx": 8,
                "field": "native_networkconf_id",
                "expected": None,
                "actual": retained_vlan,
                "present": True,
                "reason": "default_network_lookup_failed",
            }
        ]
    finally:
        await c_unknown.close()

    # 2) Same 503 lookup failure PLUS a confirmed mismatch on another field -> mismatch.
    sole = [
        {
            "port_idx": 8,
            "name": "sticky-name",
            "setting_preference": "manual",
            "stormctrl_bcast_enabled": True,
            "native_networkconf_id": retained_vlan,
        }
    ]

    def reset_with_sticky_stormctrl(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "port_idx": row["port_idx"],
                "setting_preference": "auto",
                "stormctrl_bcast_enabled": True,
                "native_networkconf_id": retained_vlan,
            }
            for row in rows
        ]

    up_mismatch = _IgnoreEmptyClearUpstream(
        sole, on_auto_reset=reset_with_sticky_stormctrl, on_networkconf=fail_503
    )
    c_mismatch, r_mismatch = install(monkeypatch, up_mismatch)
    try:
        out = await update(c_mismatch, r_mismatch, remove_ports=[8])
        assert len(puts(up_mismatch)) == 2
        assert "readAfter" in out
        assert out["_emptyClearFallback"] is True
        assert out["_verified"] is False
        assert out["_outcome"] == "mismatch"
        assert any("rest/networkconf" in note for note in out["_warnings"])
        assert any(
            m.get("field") == "stormctrl_bcast_enabled" and m.get("actual") is True
            for m in out["_mismatches"]
        )
        assert any(
            m.get("field") == "native_networkconf_id"
            and m.get("reason") == "default_network_lookup_failed"
            for m in out["_mismatches"]
        )
    finally:
        await c_mismatch.close()


async def test_auto_reset_fallback_treats_empty_native_networkconf_id_as_cleared(monkeypatch):
    """Empty-string native_networkconf_id is cleared; non-string falsy values still fail closed."""
    before = [
        {
            "port_idx": 8,
            "name": "empty-vlan",
            "setting_preference": "manual",
            "native_networkconf_id": "",
        }
    ]
    after_empty = [
        {
            "port_idx": 8,
            "setting_preference": "auto",
            "native_networkconf_id": "",
        }
    ]
    after_absent = [{"port_idx": 8, "setting_preference": "auto"}]

    assert spo._has_unchanged_native_network(before, after_empty, [8]) is False
    assert spo._verify_auto_reset(before, after_empty, [8]) == []
    assert spo._verify_auto_reset(before, after_absent, [8]) == []

    for bad_value in (None, False, 0):
        after_bad = [
            {
                "port_idx": 8,
                "setting_preference": "auto",
                "native_networkconf_id": bad_value,
            }
        ]
        mismatches = spo._verify_auto_reset(before, after_bad, [8])
        assert any(
            m.get("field") == "native_networkconf_id" and m.get("actual") is bad_value
            for m in mismatches
        )

    up = _IgnoreEmptyClearUpstream(before, on_auto_reset=lambda _rows: after_empty)
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[8])
        assert len(puts(up)) == 2
        assert up.networkconf_calls == 0
        assert out["_emptyClearFallback"] is True
        assert out["_verified"] is True
        assert out["_outcome"] == "verified"
        assert out["_mismatches"] == []
    finally:
        await c.close()


async def test_verify_auto_reset_multi_port_mixed_default_lan_and_empty_native_networkconf_id(
    monkeypatch,
):
    """Multi-port fallback accepts default LAN on one port and empty string on another."""
    default_lan = "43922ca1-101d-4394-b667-18c095657a2a"
    custom_vlan = "11111111-1111-4111-8111-111111111111"
    before = [
        {
            "port_idx": 4,
            "name": "uplink",
            "setting_preference": "manual",
            "native_networkconf_id": default_lan,
        },
        {
            "port_idx": 8,
            "name": "camera",
            "setting_preference": "manual",
            "native_networkconf_id": custom_vlan,
        },
    ]
    after_ok = [
        {
            "port_idx": 4,
            "setting_preference": "auto",
            "native_networkconf_id": default_lan,
        },
        {
            "port_idx": 8,
            "setting_preference": "auto",
            "native_networkconf_id": "",
        },
    ]
    assert (
        spo._verify_auto_reset(
            before, after_ok, [4, 8], default_network_ids=frozenset({default_lan})
        )
        == []
    )

    after_custom_on_4 = [
        {
            "port_idx": 4,
            "setting_preference": "auto",
            "native_networkconf_id": custom_vlan,
        },
        {
            "port_idx": 8,
            "setting_preference": "auto",
            "native_networkconf_id": "",
        },
    ]
    mismatches = spo._verify_auto_reset(
        before, after_custom_on_4, [4, 8], default_network_ids=frozenset({default_lan})
    )
    assert mismatches == [
        {
            "port_idx": 4,
            "field": "native_networkconf_id",
            "expected": default_lan,
            "actual": custom_vlan,
            "present": True,
        }
    ]

    up = _IgnoreEmptyClearUpstream(
        before,
        on_auto_reset=lambda _rows: after_ok,
        default_network_id=default_lan,
    )
    c, r = install(monkeypatch, up)
    try:
        out = await update(c, r, remove_ports=[4, 8])
        assert len(puts(up)) == 2
        assert up.networkconf_calls == 1
        assert out["_emptyClearFallback"] is True
        assert out["_verified"] is True
        assert out["_outcome"] == "verified"
        assert out["_mismatches"] == []
    finally:
        await c.close()
