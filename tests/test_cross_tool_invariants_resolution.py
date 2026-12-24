"""Cross-tool invariants (resolution): MAC/ID resolution, read-after and error envelopes."""

from __future__ import annotations

from tests import _cross_tool_invariants_support as _support
from tests._cross_tool_invariants_support import (
    _AREA_PREFIX,
    _AREA_WRITE_OPT_OUTS,
    _BAD_RADIUS_DELETES,
    _BL_CLASSIC,
    _BP_WIRE_TOOLS,
    _BR_KNOWN_RESOLVED,
    _BR_STATES,
    _KEY_IDS,
    _KEYS,
    _MAC_FORMS,
    _MAC_ID_PARAMS,
    _MAC_ONLY,
    _OFFLINE_MAC,
    _RELAY_AREA_CASES,
    _RELAY_CLASS_PATHS,
    _RELAY_MUTATION_TOOLS,
    _RESOLVING_WRITES,
    _SENTINEL,
    _STAMGR_TOOLS,
    MASKED_FIELDS_KEY,
    NO_UPSTREAM,
    REDACTION_MASK,
    W_BODIES,
    APIKeyConfig,
    ToolError,
    _bl_addressed_ids,
    _bl_contract,
    _bl_listed,
    _bl_records,
    _br_diffs,
    _br_id_args,
    _br_locally_matched,
    _br_run,
    _br_unknown,
    _br_with_body_id,
    _call,
    _carries,
    _ClassicFailureUpstream,
    _connected_only_reads,
    _connector,
    _eligible_ab_every_read_post_is_a_known_read_route,
    _eligible_ae_empty_or_text_body_raises_naming_the_request,
    _empty_body_upstream,
    _FailedReadAfter,
    _harness_site_id,
    _input_models,
    _invented_keys,
    _is_aggregation,
    _lz_BO_TOOLS,
    _lz_BQ2_TOOLS,
    _lz_BR_TOOLS,
    _lz_KEYLABEL_PROMISE_TOOLS,
    _lz_MAC_AS_ID,
    _lz_READ_TOOLS,
    _lz_SITES_LIST_TOOLS,
    _lz_TOOLS,
    _lz_WRITE_TOOLS,
    _max_multiplicity,
    _multi_key_candidates,
    _nested_objects,
    _NonAffirmativeClassicWriteUpstream,
    _offline_mac_args,
    _probe_counts,
    _read_post_routes,
    _ReadAfterFailureUpstream,
    _secret_run,
    _sent,
    _top_keys,
    _two_key_hosts,
    asyncio,
    class_axis,
    families,
    is_credential_field,
    json,
    lazy_parametrize,
    pytest,
    re,
    read_only,
    sc,
    server,
    tool_args,
    tool_batches,
    uh,
)


@tool_batches(
    "name", lambda: sorted(_lz_TOOLS()), eligible=_eligible_ab_every_read_post_is_a_known_read_route
)
async def test_ab_every_read_post_is_a_known_read_route(monkeypatch, name):
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream()
    try:
        await _call(monkeypatch, name, up)
    except ToolError:
        pass
    for s in up.served:
        if s.method == "POST" and not read_only.is_write_request("POST", s.path, s.sent_json):
            assert _read_post_routes.is_read_post("POST", s.path, s.sent_json), (
                f"{name}: POST {s.path} classified as a read"
            )


@pytest.mark.parametrize("cmd", ["stat", "devmgr", "stamgr", "evtmgr", "sitemgr"])
def test_ab_classic_commands_are_writes(cmd):
    path = f"/v1/connector/consoles/H/proxy/network/api/s/default/cmd/{cmd}"
    assert read_only.is_write_request("POST", path), path


def test_ac_sites_list_tools_are_derived():
    assert "query_isp_metrics" in _lz_SITES_LIST_TOOLS()


@lazy_parametrize("name", lambda: _lz_SITES_LIST_TOOLS())
async def test_ac_sites_on_two_keys_merge_every_keys_real_response(monkeypatch, name):
    hosts = _two_key_hosts()
    sites = [
        {"hostId": hosts[k][0]["id"], "siteId": _harness_site_id(hosts[k][0])} for k in _KEY_IDS
    ]
    up = uh.FakeUpstream(hosts_by_key=hosts)
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), "sites": sites}
    args.pop("host", None)
    args.pop("site", None)
    payload = uh.result_payload(await _call(monkeypatch, name, up, args, keys=_KEYS))
    own = [s for s in up.served if s.method == "POST" and not s.resolution]
    assert {s.api_key for s in own} == set(_KEY_IDS), f"{name}: not queried on both owners"
    metrics = payload["data"]["metrics"]
    assert sorted(m.get("_keyLabel") for m in metrics) == ["alpha", "beta"], metrics
    for s in own:
        for rec in s.body["data"]["metrics"]:
            assert any(uh.strip_additive(m, rec) == rec for m in metrics), f"{name}: altered"
    assert set(payload["byKey"]) == {"alpha", "beta"}
    assert all("traceId" in v for v in payload["byKey"].values()), payload["byKey"]


@tool_batches("name", _multi_key_candidates, member=_is_aggregation)
async def test_ad_multi_key_merge_keeps_the_single_key_access_path(monkeypatch, name):
    if name == "get_api_key_access":
        # By design several keys return each key's verbatim upstream body under byKey[<label>]
        # (tests/test_site_manager_whoami.py), so the single-key top-level keys move beneath it.
        return
    single = uh.result_payload(await _call(monkeypatch, name, uh.FakeUpstream()))
    multi = uh.result_payload(
        await _call(monkeypatch, name, uh.FakeUpstream(hosts_by_key=_two_key_hosts()), keys=_KEYS)
    )
    missing = _top_keys(single) - set(multi if isinstance(multi, dict) else {})
    assert missing == set(), f"{name}: multi-key result lacks the single-key keys {missing}"


@class_axis(
    "name",
    lambda: _lz_READ_TOOLS(),
    body=lambda: ["empty", "text"],
    eligible=_eligible_ae_empty_or_text_body_raises_naming_the_request,
)
async def test_ae_empty_or_text_body_raises_naming_the_request(monkeypatch, name, body):
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(get_body=body)
    try:
        await _call(monkeypatch, name, up)
    except ToolError as exc:
        msg = str(exc)
        assert "object has no attribute" not in msg, f"{name}: {msg}"
        assert "is not subscriptable" not in msg and "not iterable" not in msg, f"{name}: {msg}"


@lazy_parametrize("name", lambda: _lz_KEYLABEL_PROMISE_TOOLS())
async def test_af_keylabel_promise_is_kept(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts())
    payload = uh.result_payload(
        await _call(monkeypatch, name, up, args=sc.conformance_args(name), keys=_KEYS)
    )
    assert '"_keyLabel"' in uh.all_strings(payload), f"{name}: promised _keyLabel missing"


@pytest.mark.parametrize(
    "path",
    [
        "network/api/s/{site}/set/setting/mgmt",
        "network/api/s/{site}/upd/device/0000000000000000000000aa",
        "network/api/s/{site}/list/user",
        "network/api/s/{site}/group/user",
        "network/api/self",
        "network/api/stat/sites",
    ],
)
async def test_ag_relay_reaches_every_classic_namespace(monkeypatch, path):
    up = uh.FakeUpstream()
    args = {"host": uh.HOST, "site": uh.SITE, "path": path, "body": {"probe": "relay"}}
    res = uh.result_payload(await _call(monkeypatch, "fabric_connector_post", up, args))
    assert res["status"] == 200, res
    assert any(s.method == "POST" and "/proxy/network/api/" in s.path for s in up.served)


@pytest.mark.parametrize("name", ["fabric_connector_put", "fabric_connector_patch"])
async def test_ag_relay_forwards_params_on_write_and_reads(monkeypatch, name):
    # Generated data: the synthetic zone ids are no captured query, and an exact-capture
    # replay answers the relay's read-before / read-after GET with a harness LookupError
    # (unrecorded, so the GETs the relay sent would not be seen).
    up = uh.FakeUpstream(replay_recordings=False)
    args = {
        "host": uh.HOST,
        "site": uh.SITE,
        "path": "network/integration/v1/sites/{site_id}/firewall/policies/ordering",
        "body": {"orderedFirewallPolicyIds": {"beforeSystemDefined": []}},
        "params": {"sourceFirewallZoneId": "zs", "destinationFirewallZoneId": "zd"},
    }
    await _call(monkeypatch, name, up, args)
    relayed = [s for s in up.served if "/firewall/policies/ordering" in s.path]
    assert {s.method for s in relayed} >= {"GET", name.rsplit("_", 1)[1].upper()}, relayed
    for s in relayed:
        assert "sourceFirewallZoneId=zs" in s.query and "destinationFirewallZoneId=zd" in s.query


@pytest.mark.parametrize("name", sorted(_RESOLVING_WRITES))
async def test_bl_unknown_target_sends_no_write(monkeypatch, name):
    arg, purpose, _foreign = _RESOLVING_WRITES[name]
    up = uh.FakeUpstream()
    args = {
        **tool_args.generated_args(_lz_TOOLS()[name]),
        arg: "00000000-0000-4000-8000-0000000000ee",
    }
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, args)
    assert up.writes() == [], f"{name}: wrote with an unknown target: {up.writes()}"
    listed = _bl_listed(up, name, purpose)
    assert listed, f"{name}: harness served no records of the target kind"
    missing = [v for v in listed if v not in str(exc.value)]
    assert missing == [], f"{name}: error omits valid targets {missing[:3]}"


@pytest.mark.parametrize(
    "name", sorted(n for n, (_a, purpose, _f) in _RESOLVING_WRITES.items() if purpose)
)
async def test_bl_id_of_another_purpose_is_never_written(monkeypatch, name):
    arg, _purpose, foreign = _RESOLVING_WRITES[name]
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), arg: foreign}
    with pytest.raises(ToolError):
        await _call(monkeypatch, name, up, args)
    assert up.writes() == [], f"{name}: wrote a record of another purpose: {up.writes()}"


@pytest.mark.parametrize("name", sorted(_RESOLVING_WRITES))
async def test_bl_known_target_writes_exactly_one_resolved_record(monkeypatch, name):
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up)
    writes = up.writes()
    assert len(writes) == 1, f"{name}: {writes}"
    _arg, purpose, _f = _RESOLVING_WRITES[name]
    listed = _bl_listed(up, name, purpose)
    addressed = _bl_addressed_ids(writes[0], name)
    assert addressed and all(a in listed for a in addressed), (
        name,
        writes[0].method,
        writes[0].path,
        addressed,
    )
    args = tool_args.generated_args(_lz_TOOLS()[name])
    wanted = args[_arg]
    matches = [
        record
        for record in _bl_records(up, name, purpose)
        if any(
            isinstance(record.get(field), str)
            and record[field].casefold() == str(wanted).casefold()
            for field in ("_id", "id", "external_id", "name")
        )
    ]
    assert len(matches) == 1, (name, wanted, "target must resolve uniquely")
    assert addressed == [matches[0]["_id"]], (name, wanted, addressed)


def test_bl_policy_names_real_write_tools():
    assert set(_RESOLVING_WRITES) <= set(_lz_WRITE_TOOLS())
    expected = {
        f"{verb}_{kind}"
        for kind in _BL_CLASSIC
        for verb in ("update", "delete")
        if not (kind in {"port_profile", "dynamic_dns"} and verb == "update")
        and not (kind == "wan_interface" and verb == "delete")
    } | {
        f"{verb}_{kind}"
        for kind in ("device_tag", "radius_account", "ap_group")
        for verb in ("update", "delete")
    }
    assert expected == set(_RESOLVING_WRITES)
    assert all(_bl_contract(name) for name in expected)


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_bm_masked_secret_never_written_back(monkeypatch, name):
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "true")
    # With explicit redaction enabled, where a real secret reaches the body, its mask must
    # be dropped there (siblings kept) and reported; it must never be sent anywhere.
    from unifi_fabric import redaction

    sentinel_payload, sentinel_sent, _i = await _secret_run(monkeypatch, name, _SENTINEL)
    raw_dropped: list[str] = []
    original_report = redaction._with_dropped_report  # noqa: SLF001

    def capture_raw_sink(result, paths):
        # This is note_dropped_fields' final per-call sink, after stored-secret
        # read-back withdrawals and before path names are hidden for display.
        raw_dropped.extend(paths)
        return original_report(result, paths)

    monkeypatch.setattr(redaction, "_with_dropped_report", capture_raw_sink)
    payload, sent, _j = await _secret_run(monkeypatch, name, REDACTION_MASK)
    leaked = [b for b in sent if REDACTION_MASK in uh.all_strings(b)]
    assert leaked == [], f"{name}: the redaction mask reached upstream: {leaked}"
    if not any(_SENTINEL in uh.all_strings(b) for b in sentinel_sent):
        return  # this tool never forwards those fields; nothing can be overwritten
    if isinstance(payload, Exception) and "held the redaction mask" in str(payload):
        assert sent == [], f"{name}: masked-only refusal issued an upstream write"
        # The secret was the only field the write sends (update_protect_device_password
        # sends {devicePassword}): with the mask dropped nothing is left, and the documented
        # empty-update refusal keeps the stored value. No write, nothing overwritten.
        return
    assert sent, f"{name}: no write sent when the body held masked fields"
    if isinstance(sentinel_payload, Exception):
        return  # the harness cannot complete this tool even with real values
    assert not isinstance(payload, Exception), f"{name}: write refused: {payload}"
    reported = payload.get(MASKED_FIELDS_KEY) if isinstance(payload, dict) else None
    if isinstance(payload, list):
        reported = sorted(
            {
                field
                for record in payload
                if isinstance(record, dict)
                for field in record.get(MASKED_FIELDS_KEY, [])
            }
        )
    assert reported, f"{name}: dropped masked fields not reported: {str(payload)[:300]}"
    assert raw_dropped, f"{name}: raw dropped paths were not captured"
    # This probe injects masks only in credential fields. Withheld display names
    # cannot certify that invariant, so keep the full classifier on raw leaves.
    raw_leaves = [re.sub(r"\[\d+\]\Z", "", path.rsplit(".", 1)[-1]) for path in raw_dropped]
    assert all(is_credential_field(leaf) for leaf in raw_leaves), (
        f"{name}: raw dropped non-credential fields: {raw_dropped!r}"
    )
    from unifi_fabric.redaction import CREDENTIAL_FIELDS, CREDENTIAL_STRING_FIELDS

    explicit_names = CREDENTIAL_FIELDS | CREDENTIAL_STRING_FIELDS
    assert all(
        segment == "<key>" or (segment.isascii() and segment.lower() in explicit_names)
        for path in reported
        for segment in path.split(".")
    ), (name, reported)
    if any("kept" in uh.all_strings(b) for b in sentinel_sent):
        assert any("kept" in uh.all_strings(b) for b in sent), f"{name}: a sibling was dropped"
    if any("1812" in uh.all_strings(b) for b in sentinel_sent):
        assert any("1812" in uh.all_strings(b) for b in sent), f"{name}: a sibling was dropped"


async def test_bm_raw_leaf_guard_rejects_a_noncredential_drop(monkeypatch):
    import inspect

    original_body = _support._secret_body

    def body_with_noncredential(value):
        # This fault plants an ordinary masked field in the real write body. The
        # displayed notice withholds its name, so only the raw-leaf guard catches it.
        return {**original_body(value), "ordinary_field": value}

    monkeypatch.setattr(_support, "_secret_body", body_with_noncredential)
    property_check = inspect.unwrap(test_bm_masked_secret_never_written_back)
    with pytest.raises(AssertionError, match="raw dropped non-credential"):
        await property_check(monkeypatch, "update_wlan_config")


@pytest.mark.parametrize(
    "name",
    [
        "update_setting",
        "update_wlan_config",
        "update_dynamic_dns",
        "update_hotspot_operator",
        "update_vpn_server",
        "fabric_connector_put",
    ],
)
async def test_bm_round_trip_writes_forward_secret_fields(monkeypatch, name):
    # Guards against a vacuous (bm): these round-trip writes really forward the secret
    # fields, so the masked run above exercises the drop on them.
    _p, sent, _i = await _secret_run(monkeypatch, name, _SENTINEL)
    assert any(_SENTINEL in uh.all_strings(b) for b in sent), f"{name}: {sent}"


def test_bn_relay_lists_every_area_opt_out_and_samples_every_route_class():
    areas = {v for k, v in _AREA_WRITE_OPT_OUTS.items() if k != "connector"}
    assert set(_AREA_PREFIX) == areas, (set(_AREA_PREFIX), areas)
    classes = {label for _p, label in _connector._ALLOWLIST}
    assert set(_RELAY_CLASS_PATHS) == classes, classes ^ set(_RELAY_CLASS_PATHS)
    for route_class, path in _RELAY_CLASS_PATHS.items():
        assert _connector._validate_relay_path(path, None) == route_class, path
    # Protect really is reachable through the relay, so its opt-out is not vacuous here.
    assert any(c.startswith(_AREA_PREFIX["family:protect=deny"]) for c in classes)


@pytest.mark.parametrize(("env_var", "route_class", "method"), _RELAY_AREA_CASES)
async def test_bn_relay_honours_every_area_opt_out(monkeypatch, env_var, route_class, method):
    up = uh.FakeUpstream()
    args = {
        "host": uh.HOST,
        "site": uh.SITE,
        "path": _RELAY_CLASS_PATHS[route_class],
        "body": {"probe": "relay"},
    }
    call = _call(
        monkeypatch, _RELAY_MUTATION_TOOLS[method], up, args, env=tool_args.optout_env(env_var)
    )
    if route_class.startswith(_AREA_PREFIX[env_var]):
        with pytest.raises(ToolError) as exc:
            await call
        assert env_var in str(exc.value), f"{route_class} {method}: {exc.value}"
        assert up.served == [], f"{route_class} {method}: upstream called: {up.served}"
    else:
        # Another area's opt-out never blocks this route class.
        await call
        assert any(s.method == method for s in up.served), (route_class, method, up.served)


@pytest.mark.parametrize("method", sorted(_RELAY_MUTATION_TOOLS))
async def test_bn_relayed_mutation_is_sent_once_on_429(monkeypatch, method):
    # A relayed mutation is never auto-retried on 429 (a retry can repeat a physical
    # Protect action); the 429 is surfaced.
    async def _no_sleep(_s: float) -> None:
        return None

    monkeypatch.setattr("unifi_fabric.client.asyncio.sleep", _no_sleep)
    up = uh.FakeUpstream(mode="error", error_status=429, error_body='{"error":"slow down"}')
    args = {
        "host": uh.HOST,
        "path": _RELAY_CLASS_PATHS["protect-integration"],
        "body": {"probe": "relay"},
    }
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, _RELAY_MUTATION_TOOLS[method], up, args)
    assert "429" in str(exc.value) and "NOT retried" in str(exc.value), str(exc.value)
    sent = [s for s in up.served if s.method == method]
    assert len(sent) == 1, f"{method}: {len(sent)} attempts: {sent}"


@tool_batches("name", lambda: _lz_BO_TOOLS())
async def test_bo_no_invented_top_level_key(monkeypatch, name):
    up = uh.FakeUpstream()
    payload = uh.result_payload(await _call(monkeypatch, name, up))
    invented = _invented_keys(name, payload, up)
    assert invented == [], f"{name}: invented top-level key(s) {invented}"


@tool_batches("name", lambda: _lz_BO_TOOLS())
async def test_bo_no_invented_top_level_key_when_merging_keys(monkeypatch, name):
    """The multi-key merge shape (two keys, consoles split between them) invents no key
    either (no ``key_labels``: the keys covered are the additive ``_key_labels``)."""
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts())
    try:
        payload = uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
    except ToolError:
        return  # not drivable under two keys with generated args; covered single-key
    invented = _invented_keys(name, payload, up)
    assert invented == [], f"{name}: invented top-level key(s) {invented}"


def test_bo_list_wan_interfaces_returns_upstream_bodies(monkeypatch):
    """The pass-through contract's own case: the WAN list under its upstream key and the
    stat/health body verbatim (every subsystem, nothing filtered out) under ``_health``; no
    ``wans`` / ``wanHealth``."""
    up = uh.FakeUpstream()
    payload = uh.result_payload(asyncio.run(_call(monkeypatch, "list_wan_interfaces", up)))
    health = [s.body for s in up.served if s.path.endswith("/stat/health")]
    assert len(health) == 1 and payload["_health"] == health[0]
    assert "wans" not in payload and "wanHealth" not in payload
    assert payload["data"] == [
        r for s in up.served if s.path.endswith("/wans") for r in uh.upstream_records(s.body)
    ]


@tool_batches("name", lambda: _lz_BO_TOOLS())
async def test_bo_no_invented_key_when_upstream_records_are_sparse(monkeypatch, name):
    """Generic records only (no recorded real fields such as ``port_table``): a key the
    upstream record does not carry is never added, as ``null`` or otherwise."""
    up = uh.FakeUpstream(recorded_routes={})
    try:
        payload = uh.result_payload(await _call(monkeypatch, name, up))
    except ToolError:
        return  # not drivable without the recorded shapes; covered by the main bo case
    invented = _invented_keys(name, payload, up)
    assert invented == [], f"{name}: invented top-level key(s) {invented}"


def test_bo_sparse_case_drives_the_device_port_state_view(monkeypatch):
    up = uh.FakeUpstream(recorded_routes={})
    payload = uh.result_payload(asyncio.run(_call(monkeypatch, "get_device_port_state", up)))
    assert "_device_record" in payload
    assert "port_table" not in payload and "lldp_table" not in payload


@tool_batches("name", lambda: sorted(n for n in _lz_TOOLS() if n not in NO_UPSTREAM))
async def test_bp_empty_body_success_is_an_explicit_result(monkeypatch, name):
    from unifi_fabric.list_results import output_schema_admits_null_payload

    up = _empty_body_upstream(name)
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError:
        return  # an actionable error (property ae / w), not an empty result
    assert res.content, f"{name}: an empty-body success produced an empty MCP result"
    if output_schema_admits_null_payload(_lz_TOOLS()[name].output_schema):
        assert res.structured_content is not None, f"{name}: no structuredContent"
    if uh.result_payload(res) == {"result": None}:
        assert [getattr(b, "text", None) for b in res.content] == ["null"]


@pytest.mark.parametrize("name", _BP_WIRE_TOOLS)
async def test_bp_empty_body_write_through_a_real_fastmcp_client(monkeypatch, name):
    from fastmcp import Client

    up = uh.FakeUpstream(write_body="empty")
    uh.install(monkeypatch, up, tool_mode="full")
    async with Client(server.mcp) as mcp_client:
        res = await mcp_client.call_tool(name, tool_args.generated_args(_lz_TOOLS()[name]))
    assert not res.is_error and up.writes()
    assert [getattr(b, "text", None) for b in res.content] == ["null"]
    assert res.structured_content == {"result": None}
    assert res.data is None


def test_bq_mac_as_id_covers_each_family():
    fams = families.build_family_index()
    tools = {n for n, _ in _lz_MAC_AS_ID()}
    assert {"get_device", "restart_device", "get_client", "block_client"} <= tools
    for param in _MAC_ID_PARAMS:
        accepting = {fams.get(n) for n, p in _lz_MAC_AS_ID() if p == param}
        for name, tool in _lz_TOOLS().items():
            props = (tool.parameters or {}).get("properties") or {}
            if param in props and fams.get(name) in accepting and name not in _MAC_ONLY:
                assert (name, param) in _lz_MAC_AS_ID(), (
                    f"{name}: {param} does not accept a MAC like the rest of its family"
                )


@lazy_parametrize("form", lambda: sorted(_MAC_FORMS))
@lazy_parametrize(("name", "param"), lambda: _lz_MAC_AS_ID())
async def test_bq_mac_as_id_acts_like_the_id(monkeypatch, name, param, form):
    by_id = uh.FakeUpstream(replay_recordings=False)
    uh.install(monkeypatch, by_id)
    args = tool_args.generated_args(_lz_TOOLS()[name])
    res_id = await _call(monkeypatch, name, by_id, args={**args, param: uh.ARG_ID})
    by_mac = uh.FakeUpstream(replay_recordings=False)
    res_mac = await _call(monkeypatch, name, by_mac, args={**args, param: _MAC_FORMS[form]})
    if name in _lz_WRITE_TOOLS():
        assert _sent(by_mac) == _sent(by_id), f"{name}: the MAC wrote something else"
    else:
        assert uh.result_payload(res_mac) == uh.result_payload(res_id)
        target = [s.path for s in by_id.served if not s.resolution and uh.ARG_ID in s.path]
        assert target and all(any(s.path == t for s in by_mac.served) for t in target), (
            f"{name}: the MAC did not reach the id's request"
        )


@lazy_parametrize(("name", "param"), lambda: _lz_MAC_AS_ID())
async def test_bq_unknown_mac_fails_listing_choices_before_any_write(monkeypatch, name, param):
    up = uh.FakeUpstream(replay_recordings=False)
    uh.install(monkeypatch, up)
    args = tool_args.generated_args(_lz_TOOLS()[name])
    try:
        await _call(monkeypatch, name, up, args={**args, param: _OFFLINE_MAC})
    except ToolError as err:
        assert up.writes() == [], f"{name}: wrote for an unknown MAC"
        msg = str(err)
        assert _OFFLINE_MAC in msg.lower() and (uh.ARG_ID in msg or uh.ARG_MAC in msg.lower()), (
            f"{name}: error lists no valid choice: {msg[:300]}"
        )
        return
    # No error: only a write addressed upstream by the MAC itself may proceed, sending the
    # MAC as given, in the body or in the route (the controller knows clients that no list shows,
    # e.g. blocked ones).
    writes = up.writes()
    assert len(writes) == 1 and (
        _carries(writes[0].sent_json, _OFFLINE_MAC) or _OFFLINE_MAC in writes[0].path.lower()
    ), (
        f"{name}: an unknown MAC neither failed nor was sent as the write's address: "
        f"{[(w.method, w.path, w.sent_json) for w in writes]}"
    )


def test_bq2_covers_the_mac_addressed_writes():
    assert set(_STAMGR_TOOLS) <= set(_lz_BQ2_TOOLS()), _lz_BQ2_TOOLS()
    assert "forget_device" in _lz_BQ2_TOOLS() and "locate_device" in _lz_BQ2_TOOLS(), (
        _lz_BQ2_TOOLS()
    )


@lazy_parametrize("name", lambda: _lz_BQ2_TOOLS())
async def test_bq2_mac_write_never_reads_a_connected_only_list(monkeypatch, name):
    up = uh.FakeUpstream()
    args = _offline_mac_args(name)
    try:
        await _call(monkeypatch, name, up, args=args)
    except ToolError:
        pass  # e.g. a device MAC not among the site's adopted devices
    assert _connected_only_reads(up) == [], (
        f"{name}: a MAC-addressed write read a connected-only list "
        f"{_connected_only_reads(up)}, so an offline target could not be addressed"
    )


@pytest.mark.parametrize("name", _STAMGR_TOOLS)
async def test_bq2_stamgr_sends_an_unlisted_mac_once_with_no_read(monkeypatch, name):
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up, args=_offline_mac_args(name))
    writes = up.writes()
    assert len(writes) == 1 and writes[0].path.endswith("/cmd/stamgr"), writes
    assert writes[0].sent_json["mac"] == _OFFLINE_MAC
    reads = [s.path for s in up.served if s.method == "GET" and not s.resolution]
    assert reads == [], f"{name}: read {reads} before addressing a MAC"


@class_axis("name", lambda: _lz_BR_TOOLS(), state=lambda: sorted(_BR_STATES))
async def test_br_matched_id_is_sent_in_the_upstream_spelling(monkeypatch, name, state):
    env, site_count = _BR_STATES[state]
    uh.install(monkeypatch, uh.FakeUpstream(replay_recordings=False))
    args = tool_args.generated_args(_lz_TOOLS()[name])
    ids = _br_id_args(args)
    local = {a for a in ids if await _br_locally_matched(monkeypatch, name, args, a)}
    if name in _BR_KNOWN_RESOLVED:
        assert _BR_KNOWN_RESOLVED[name] in local, f"{name}: target id not resolved locally"
    base, base_up = await _br_run(monkeypatch, name, args, env, site_count)
    assert base, f"{name} [{state}]: the upstream-spelling call sent no write"
    # A body identity field naming the target, in the record kind's own key (Classic / v2
    # ``_id``; Integration / Protect ``id``), spelt like the id argument.
    target = next(iter(sorted(local)), ids[0])
    field = "_id" if uh.family(str(base[0]["path"])) in ("classic", "v2") else "id"
    base_args = _br_with_body_id(name, args, args[target], field)
    upper = {k: args[k].upper() for k in ids}
    upper_args = _br_with_body_id(name, {**args, **upper}, upper[target], field)
    base, _ = await _br_run(monkeypatch, name, base_args, env, site_count)
    got, _ = await _br_run(monkeypatch, name, upper_args, env, site_count)
    assert len(got) == len(base), f"{name} [{state}]: {len(base)} writes became {len(got)}"
    # Only a FORWARDED id may differ, and only as the caller's spelling of it.
    forwarded = {args[a]: upper[a] for a in ids if a not in local}
    for b, g in zip(base, got, strict=True):
        for where, bv, gv in _br_diffs(b, g):
            respelt = isinstance(bv, str) and any(
                c in bv and gv == bv.replace(c, u) for c, u in forwarded.items()
            )
            assert respelt, (
                f"{name} [{state}]: {g['method']} {where} sent {gv!r} where the upstream "
                f"spelling sends {bv!r} (locally matched: {sorted(local)})"
            )
    # Every locally matched id: its caller spelling reaches no request at all.
    for a in local:
        leaked = [r for r in got if upper[a] in json.dumps(r)]
        assert leaked == [], f"{name} [{state}]: caller spelling of {a} sent: {leaked[:1]}"


def test_br_covers_the_resolving_writes():
    assert set(_BR_KNOWN_RESOLVED) <= set(_lz_BR_TOOLS()), set(_BR_KNOWN_RESOLVED) - set(
        _lz_BR_TOOLS()
    )


@pytest.mark.parametrize("name", sorted(_BR_KNOWN_RESOLVED))
async def test_br_unknown_upper_case_id_sends_no_write(monkeypatch, name):
    """An upper-case id that names no record is still refused before any write."""
    arg = _BR_KNOWN_RESOLVED[name]
    args = tool_args.generated_args(_lz_TOOLS()[name])
    up = uh.FakeUpstream()
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, {**args, arg: _br_unknown(args[arg])})
    assert up.writes() == [], f"{name}: {up.writes()}"
    assert _br_unknown(args[arg]) in str(exc.value)


@class_axis(
    "name",
    lambda: _lz_WRITE_TOOLS(),
    fault=lambda: ["http", "rate_limit", "transport", "shape"],
    scope=lambda: ["single", "multi", "capped"],
)
async def test_bs_failed_read_after_never_proves_verification(monkeypatch, name, fault, scope):
    up = _FailedReadAfter(mode=f"after_{fault}")
    keys = (
        [
            APIKeyConfig(key="synthetic-alpha", label="alpha"),
            APIKeyConfig(key="synthetic-beta", label="beta"),
        ]
        if scope == "multi"
        else None
    )
    env = {"UNIFI_PAGINATE_MAX_PAGES": "1"} if scope == "capped" else {}
    try:
        res = await _call(monkeypatch, name, up, env=env, keys=keys)
    except Exception as exc:
        if not up.writes():
            return  # Pre-write validation cannot claim a failed read-after succeeded.
        pytest.fail(f"{name}: read-after failure raised away write evidence: {exc}")
    if not up.writes():
        return  # A read-before no-op or capped resolution sent no write to verify.
    if not getattr(up, "failed_read_after_calls", 0):
        # A successful write may return the updated resource itself; no GET failed.
        # Error/unknown verdicts apply only when this mock actually injected a fault.
        return
    payload = uh.result_payload(res)
    nodes = list(_nested_objects(payload))
    if fault != "shape" and any(
        set(node).intersection({"verified", "_verified", "noOp", "_noOp", "readAfter"})
        for node in nodes
    ):
        assert any(node.get("readAfterError") or node.get("_readAfterError") for node in nodes), (
            name,
            fault,
            payload,
        )
    for node in nodes:
        for key in ("verified", "_verified"):
            assert node.get(key) is None, (name, fault, node)
        if fault != "shape" or "_verified" in node:
            for key in ("noOp", "_noOp"):
                assert node.get(key) is None, (name, fault, node)


@tool_batches("name", lambda: sorted(_lz_TOOLS()))
def test_bt_caller_models_hide_validation_input(name):
    from typing import get_type_hints

    from pydantic import ValidationError

    sentinel = "synthetic-validation-secret-sentinel"
    models = set()
    for annotation in get_type_hints(_lz_TOOLS()[name].fn).values():
        models.update(_input_models(annotation))
    for model in models:
        assert model.model_config.get("hide_input_in_errors") is True, (name, model)
        with pytest.raises(ValidationError) as caught:
            model.model_validate(sentinel)
        assert sentinel not in str(caught.value), (name, model)


@pytest.mark.parametrize("name", ["get_device_radios", "update_device_radio"])
async def test_bq_classic_error_envelopes_never_claim_success(monkeypatch, name):
    up = _ClassicFailureUpstream()
    try:
        result = uh.result_payload(await _call(monkeypatch, name, up))
    except ToolError as exc:
        result = str(exc)
    failed = [
        s
        for s in up.served
        if isinstance(s.body, dict) and s.body.get("meta", {}).get("rc") == "error"
    ]
    assert failed, f"{name}: failure envelope was not exercised"
    if failed:
        text = str(result)
        assert "catalog-classic-error" in text, name
        assert "failed-classic-envelope" in text, name
        assert "full-classic-reason" in text, name
        if isinstance(result, dict):
            for flag in ("verified", "_verified", "noOp", "_noOp", "changed"):
                assert result.get(flag) is None, (name, flag, result.get(flag))


@pytest.mark.parametrize("name", ["update_device_radio"])
@pytest.mark.parametrize("failure", ["429", "runtime", "500"])
async def test_br_failed_read_after_keeps_write_evidence(monkeypatch, name, failure):
    up = _ReadAfterFailureUpstream()
    up.failure = failure
    try:
        payload = uh.result_payload(
            await _call(
                monkeypatch,
                name,
                up,
                {**tool_args.generated_args(_lz_TOOLS()[name]), "radios": {"na": {"ht": 40}}},
            )
        )
    except ToolError:
        pytest.fail(f"{name}: exception discarded an applied write")
    writes = up.writes()
    assert writes, f"{name}: write branch was not exercised"
    assert payload.get("readAfterError"), f"{name}: failed read-after was not exercised"
    # Every successful write body must survive even when subsequent verification fails.
    for write in writes:
        if isinstance(write.body, dict):
            assert any(
                all(node.get(k) == v for k, v in write.body.items())
                for node in _nested_objects(payload)
            ), f"{name}: write response lost"
    for flag in ("verified", "_verified", "noOp", "_noOp", "changed"):
        assert payload.get(flag) is None, (name, flag, payload.get(flag))


def test_record_counts_ignore_additive_projections_but_keep_upstream_duplicates():
    record = {"probe": "upstream-record"}
    payload = {"data": [record], "_device": record, "_projection": [record, record]}
    assert _probe_counts(payload) == {"upstream-record": 1}
    assert _max_multiplicity(payload) == 1
    duplicated = {"data": [record, record], "_device": record}
    assert _probe_counts(duplicated) == {"upstream-record": 2}
    assert _max_multiplicity(duplicated) == 2


@pytest.mark.parametrize("body", W_BODIES)
@pytest.mark.parametrize("fail_read_after", [False, True])
async def test_w_ap_write_no_meta_preserves_response_and_reads_after(
    monkeypatch, body, fail_read_after
):
    up = uh.FakeUpstream(write_body=body, fail_reads_after_write=fail_read_after)
    payload = uh.result_payload(await _call(monkeypatch, "update_device_radio", up))
    assert len(up.writes()) == 1
    assert payload["response"] == uh.DECODED_BODIES[body]
    if fail_read_after:
        assert payload["readAfterError"]
        assert payload["_verified"] is None
    else:
        assert "readAfter" in payload
        assert isinstance(payload["_verified"], bool)
        assert "readAfterError" not in payload


@pytest.mark.parametrize("rc", [None, "error", "OK"])
async def test_w_ap_write_requires_exact_classic_affirmative_rc(monkeypatch, rc):
    up = _NonAffirmativeClassicWriteUpstream(write_body="list")
    up.rc = rc
    with pytest.raises(ToolError, match="Classic API error|Classic operation failed"):
        await _call(monkeypatch, "update_device_radio", up)
    assert len(up.writes()) == 1


@pytest.mark.parametrize("method,suffix,body", _BAD_RADIUS_DELETES)
def test_radius_addressed_ids_reject_wrong_collection_action_method_or_body(
    method,
    suffix,
    body,
):
    prefix = f"/v1/connector/consoles/{uh.HOST_ID}/proxy/network"
    write = uh.Served(method, prefix + suffix, 200, None, False, sent_json=body)
    assert _bl_addressed_ids(write) == []


@pytest.mark.parametrize("corruption", ["collection", "target"])
async def test_radius_resolved_write_invariant_rejects_corrupted_transport(monkeypatch, corruption):
    original = _call

    async def corrupt_call(mp, name, up, *args, **kwargs):
        result = await original(mp, name, up, *args, **kwargs)
        write = up.writes()[0]
        if corruption == "collection":
            write.path = write.path.replace("/radius/users/", "/firewallgroups/")
        else:
            collection = write.path.removesuffix("/batch_delete")
            for served in up.served:
                if served.method == "GET" and served.path == collection:
                    served.body.append({**served.body[0], "_id": "another-listed-account"})
            write.sent_json = ["another-listed-account"]
        return result

    monkeypatch.setattr(__name__ + "._call", corrupt_call)
    with pytest.raises(AssertionError):
        await test_bl_known_target_writes_exactly_one_resolved_record(
            monkeypatch,
            "delete_radius_account",
        )


def __getattr__(name: str):
    return _support.__getattr__(name)
