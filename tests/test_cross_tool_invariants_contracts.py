"""Cross-tool invariants (contracts): query parameters, paging consistency and delete previews."""

from __future__ import annotations

from tests import _cross_tool_invariants_support as _support
from tests._cross_tool_invariants_support import (
    _ANY_HANDOFF,
    _ARRAY_UNION,
    _BAD_RADIUS_DELETES,
    _BG_PROBE,
    _COLLIDING,
    _FILTER_EXAMPLE,
    _LITERAL,
    _NO_DRY_RUN_CLAIM,
    _NOT_PASS_THROUGH_BODY,
    _PAGING_EXEMPT,
    _PROBE_QS,
    _QUERY_ARG_ALIASES,
    _RESOLVED_ALIASES,
    _RESOLVING_WRITES,
    DERIVED,
    ENUMERATING,
    NO_UPSTREAM,
    PAGING_FAMILIES,
    RAW_RELAY,
    READ_QUERY_ENUMS,
    SELECT,
    ToolError,
    _aa_extra_contracts,
    _all_description_text,
    _all_descriptions,
    _all_keys,
    _call,
    _completed_write_claims,
    _drained_totals,
    _dry_run_previews,
    _eligible_bb_body_keys_named_like_parameters_are_sent,
    _eligible_bc_write_forwards_every_field_its_spec_schema_accepts,
    _eligible_be_path_arguments_reject_query_and_path_characters,
    _eligible_bi_offset_drains_return_the_upstream_total,
    _enum_values,
    _is_delete_preview,
    _is_delete_tool,
    _lz_ARRAY_ARG_TOOLS,
    _lz_DELETE_TOOLS,
    _lz_DELETION_TOOLS,
    _lz_FREE_FORM_WRITE_TOOLS,
    _lz_HANDOFFS,
    _lz_PAGING_TARGETS,
    _lz_READ_QUERY_TARGETS,
    _lz_READ_TOOLS,
    _lz_TOOLS,
    _lz_WRITE_QUERY_TARGETS,
    _lz_WRITE_TOOLS,
    _object_params,
    _optional_array_args,
    _page_values,
    _pages,
    _paging_target_for,
    _path_string_args,
    _preview_param_sets,
    _probe,
    _query_arg,
    _read_query_targets_for,
    _request_body_props,
    _sent_values,
    _snake,
    _spec_operation,
    _specced_body_writes,
    _usage_workflows,
    _write_bodies,
    _write_query_targets_for,
    httpx,
    is_dry_run_preview,
    lazy_parametrize,
    pytest,
    quote,
    re,
    read_only,
    sc,
    tool_args,
    tool_batches,
    uh,
)


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_ba_read_only_refuses_write_tools_before_any_upstream_call(monkeypatch, name):
    up = uh.FakeUpstream()
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, env={read_only.ENV_VAR: "deny"})
    assert read_only.ENV_VAR in str(exc.value), f"{name}: {exc.value}"
    served = [(s.method, s.path) for s in up.served]
    assert served == [], f"{name}: upstream called before the read-only refusal: {served}"


@tool_batches("name", lambda: _lz_READ_TOOLS())
async def test_ba_read_tools_still_run_in_read_only_mode(monkeypatch, name):
    up = uh.FakeUpstream()
    try:
        await _call(monkeypatch, name, up, env={read_only.ENV_VAR: "deny"})
    except ToolError as exc:
        assert read_only.ENV_VAR not in str(exc), f"{name}: read tool refused: {exc}"


@pytest.mark.parametrize("field", ["readOnlyHint", "read_only_hint"])
def test_ba_middleware_reads_either_sdk_hint_name(field):
    from types import SimpleNamespace

    from unifi_fabric.read_only_tools import _is_read_tool

    assert _is_read_tool(SimpleNamespace(annotations=SimpleNamespace(**{field: True})))
    assert not _is_read_tool(SimpleNamespace(annotations=SimpleNamespace(**{field: False})))
    assert not _is_read_tool(SimpleNamespace(annotations=None))


@tool_batches(
    "name",
    lambda: _lz_FREE_FORM_WRITE_TOOLS(),
    eligible=_eligible_bb_body_keys_named_like_parameters_are_sent,
)
async def test_bb_body_keys_named_like_parameters_are_sent(monkeypatch, name):
    tool = _lz_TOOLS()[name]
    args = sc.conformance_args(name)
    id_args = [p for p in (tool.parameters.get("properties") or {}) if p.endswith("_id")]
    colliding = {k: f"probe-{k}-value" for k in (*_COLLIDING, *id_args)}
    injected = [p for p in _object_params(name) if isinstance(args.get(p), dict)]
    if not injected:
        raise AssertionError("inapplicable case was not filtered before batching")
    for param in injected:
        args[param] = {**args[param], **colliding}
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up, args=args)
    sent = _all_keys(_write_bodies(up))
    missing = [k for k, v in colliding.items() if v not in sent.get(k, [])]
    assert missing == [], f"{name}: body keys not sent verbatim: {missing}"


def test_bc_pass_through_exemptions_are_body_writes():
    assert set(_NOT_PASS_THROUGH_BODY) <= set(_specced_body_writes())


@tool_batches(
    "name",
    lambda: _specced_body_writes(),
    eligible=_eligible_bc_write_forwards_every_field_its_spec_schema_accepts,
)
async def test_bc_write_forwards_every_field_its_spec_schema_accepts(monkeypatch, name):
    tool = _lz_TOOLS()[name]
    args = sc.conformance_args(name)
    if name == "fabric_connector_get":
        args["path"] = f"protect/api/cameras/{uh.ARG_ID}/enable-control"
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up, args=args)
    targets = [_spec_operation(s.method, s.path) for s in up.writes()]
    targets = [t for t in targets if t is not None]
    accepted: set[str] = set()
    for spec, _template, op in targets:
        accepted |= _request_body_props(spec, op)
    if not accepted:
        if name in _NOT_PASS_THROUGH_BODY:
            raise AssertionError("inapplicable case was not filtered before batching")
        # No published request schema (Classic and private controller routes): the object
        # argument is forwarded as given, so a non-reserved key put into every object
        # argument (optional ones included) must reach the write verbatim.
        probes = {"probeField": "probe-probeField"}
        for param in _object_params(name):
            args[param] = {**(args.get(param) or {}), **probes}
    else:
        from unifi_fabric.shared_shapes import _payload

        probes = {f: f"probe-{f}" for f in accepted & _payload._INTEGRATION_READONLY_FIELDS}
        props = (tool.parameters or {}).get("properties") or {}
        if "name" in accepted and "name" not in props:
            probes["name"] = "probe-name-field"
        injected = [p for p in _object_params(name) if isinstance(args.get(p), dict)]
        if not probes or not injected:
            raise AssertionError("inapplicable case was not filtered before batching")
        for param in injected:
            # A body "id" names the target, so only the addressed one is accepted.
            if "id" in probes and "id" in args[param]:
                probes["id"] = args[param]["id"]
            args[param] = {**args[param], **probes}
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up, args=args)
    sent = _all_keys(
        [dict(httpx.QueryParams(request.query)) for request in up.writes()]
        if name == "fabric_connector_get"
        else _write_bodies(up)
    )
    dropped = [k for k, v in probes.items() if v not in sent.get(k, [])]
    assert dropped == [], f"{name}: spec-accepted body fields dropped: {dropped}"


def test_bd_write_query_parameters_are_swept():
    # the sweep is not vacuous: the four Network write operations with query parameters
    assert {
        "delete_network",
        "delete_wifi_broadcast",
        "bulk_delete_hotspot_vouchers",
        "set_firewall_policy_ordering",
    } <= set(_lz_WRITE_QUERY_TARGETS())


@tool_batches(
    "name",
    lambda: sorted(n for n in _lz_TOOLS() if n not in RAW_RELAY),
    member=_write_query_targets_for,
)
async def test_bd_spec_query_parameters_reachable(monkeypatch, name):
    props = (_lz_TOOLS()[name].parameters or {}).get("properties") or {}
    base = sc.conformance_args(name)
    for _template, qp in await _write_query_targets_for(name):
        for qname, required in qp.items():
            if required:
                continue  # sent on every call: test_spec_conformance proves it
            arg = qname if qname in props else _snake(qname)
            assert arg in props, f"{name}: optional spec query {qname!r} has no tool argument"
            up = uh.FakeUpstream()
            await _call(monkeypatch, name, up, args=dict(base))
            sent = [s.query for s in up.writes()]
            assert all(f"{qname}=" not in q for q in sent), f"{name}: {qname} sent unasked"
            up = uh.FakeUpstream()
            await _call(monkeypatch, name, up, args={**base, arg: True})
            sent = [s.query for s in up.writes()]
            assert any(f"{qname}=true" in q for q in sent), f"{name}: {qname} not sent: {sent}"


def test_bd_read_query_parameters_are_swept():
    # the sweep is not vacuous: the read tools whose optional spec query parameters are
    # pass-through arguments
    assert {
        "get_camera_snapshot",
        "get_isp_metrics",
        "list_devices",
        "list_all_devices",
        "list_all_clients",
        "get_site_inventory",
    } <= set(_lz_READ_QUERY_TARGETS())


@tool_batches("name", lambda: sorted(_lz_TOOLS()), member=_read_query_targets_for)
async def test_bd_read_spec_query_parameters_reachable(monkeypatch, name):
    props = (_lz_TOOLS()[name].parameters or {}).get("properties") or {}
    base = sc.conformance_args(name)
    for template, qp in await _read_query_targets_for(name):
        for qname, required in qp.items():
            if required:
                continue  # sent on every call: test_spec_conformance proves it
            arg = _query_arg(name, template, qname, props)
            assert arg in props, f"{name}: optional spec query {qname!r} has no tool argument"
            if (name, qname) in _RESOLVED_ALIASES or arg in base:
                continue
            up = uh.FakeUpstream(replay_recordings=False)
            await _call(monkeypatch, name, up, args=dict(base))
            if props[arg].get("default") is None:
                # an argument with a documented non-null default sends that default
                assert _sent_values(up, template, qname) == [], f"{name}: {qname} sent unasked"
            value, wire = _probe(props[arg], arg)
            enum = READ_QUERY_ENUMS.get((name, template), {}).get(qname)
            if enum and isinstance(value, str):
                value = wire = str(enum[-1])  # an accepted value, not the default
            up = uh.FakeUpstream(replay_recordings=False)
            await _call(monkeypatch, name, up, args={**base, arg: value})
            sent = _sent_values(up, template, qname)
            assert wire in sent, f"{name}: {qname} not sent verbatim from {arg}: {sent}"


def test_bd_paging_targets_are_swept():
    assert {
        "list_wifi_broadcasts",
        "list_acl_rules",
        "list_traffic_matching_lists",
        "list_site_to_site_tunnels",
        "list_wan_interfaces",
        "list_pending_devices",
        "list_countries",
        "list_networks",
        "list_clients",
        "list_mobility_devices",
        "list_mobility_clients",
        "list_carrier_subscribers",
        "list_hosts",
        "list_sites",
        "list_devices",
    } <= set(_lz_PAGING_TARGETS())
    assert set(_PAGING_EXEMPT) <= set(_lz_PAGING_TARGETS())
    assert {fam for _t, fam in _lz_PAGING_TARGETS().values()} == set(PAGING_FAMILIES)


@tool_batches(
    "name",
    lambda: sorted(n for n in _lz_TOOLS() if n.startswith("list_") and n not in _PAGING_EXEMPT),
    member=_paging_target_for,
)
async def test_bd_list_tools_expose_spec_paging_and_fetch_one_page(monkeypatch, name):
    props = (_lz_TOOLS()[name].parameters or {}).get("properties") or {}
    template, family = await _paging_target_for(name)
    entry = PAGING_FAMILIES[family]
    for arg in entry:
        assert arg in props, f"{name}: the spec pages with {family} but the tool has no {arg}"
        assert props[arg].get("default") is None, f"{name}: {arg} must default to drain-all"
    base = sc.conformance_args(name)
    # Mobility's fixture supplies a terminal total for offset 7 and limit 3.
    up = uh.FakeUpstream(
        mode="paged" if name in {"list_mobility_clients", "list_mobility_devices"} else "normal",
        replay_recordings=False,
    )
    await _call(monkeypatch, name, up, args={**base, **{a: v for a, (v, _q, _w) in entry.items()}})
    pages = _pages(up, template)
    assert len(pages) == 1, f"{name}: manual paging must fetch one page, fetched {len(pages)}"
    for _value, qname, wire in entry.values():
        assert _page_values(up, template, qname) == [wire], (name, qname)
    first_arg, (value, qname, wire) = next(iter(entry.items()))
    # Mobility's first response has nine rows without a total; the next request
    # distinguishes a logical boundary from an unpaged or short-page response.
    up = uh.FakeUpstream(
        mode="paged" if name in {"list_mobility_clients", "list_mobility_devices"} else "normal",
        replay_recordings=False,
    )
    payload = uh.result_payload(await _call(monkeypatch, name, up, args={**base, first_arg: value}))
    if name in {"list_mobility_clients", "list_mobility_devices"}:
        pages = _pages(up, template)
        from urllib.parse import parse_qs

        assert len(pages) == 2
        assert [parse_qs(page.query) for page in pages] == [
            {"limit": ["3"]},
            {"offset": ["3"], "limit": ["1"]},
        ]
        assert _page_values(up, template, "limit") == ["3", "1"]
        assert _page_values(up, template, "offset") == ["3"]
        assert payload["data"] == up._items(pages[0].path, 9)[:3]
        assert payload["_pageSize"] == {
            "requested": 3,
            "sent": [3, 1],
            "effective": 3,
            "returned": 3,
        }
        assert payload["_nextOffset"] == 3
        up = uh.FakeUpstream(mode="paged", replay_recordings=False)
        await _call(monkeypatch, name, up, args={**base, "offset": 7})
        assert len(_pages(up, template)) == 1
        assert _page_values(up, template, "offset") == ["7"]
        assert _page_values(up, template, "limit") == []
    else:
        assert len(_pages(up, template)) == 1, f"{name}: {first_arg} alone must fetch one page"
        assert _page_values(up, template, qname) == [wire], (name, qname)


def test_bd_query_arg_aliases_name_real_arguments():
    assert ("list_devices", "hostIds[]") in _QUERY_ARG_ALIASES
    for alias_key, arg in _QUERY_ARG_ALIASES.items():
        props = (_lz_TOOLS()[alias_key[0]].parameters or {}).get("properties") or {}
        assert arg in props, f"{alias_key}: alias {arg!r} is not a tool argument"


async def test_bd_required_query_dict_fails_fast_naming_the_field(monkeypatch):
    up = uh.FakeUpstream()
    args = {**sc.conformance_args("bulk_delete_hotspot_vouchers"), "filter_params": {}}
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, "bulk_delete_hotspot_vouchers", up, args=args)
    assert "filter" in str(exc.value)
    assert up.served == [], "upstream called without the spec-required filter"


@tool_batches(
    "name",
    lambda: sorted(n for n in _lz_TOOLS() if n not in RAW_RELAY),
    eligible=_eligible_be_path_arguments_reject_query_and_path_characters,
)
async def test_be_path_arguments_reject_query_and_path_characters(monkeypatch, name):
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    args = sc.conformance_args(name)
    up = uh.FakeUpstream()
    try:
        await _call(monkeypatch, name, up, args=dict(args))
    except ToolError:
        raise AssertionError("unexpected baseline call error") from None
    for arg in _path_string_args(name, up, args):
        for probe in (_PROBE_QS, "zzq/x#y"):
            up = uh.FakeUpstream()
            try:
                await _call(monkeypatch, name, up, args={**args, arg: probe})
            except ToolError:
                pass
            primary = [s for s in up.served if not s.resolution]
            leaked = [
                (s.method, s.raw_path, s.query)
                for s in primary
                if "x=1" in s.query
                or ("zzq" in s.raw_path and quote(probe, safe="") not in s.raw_path.split("/"))
            ]
            assert leaked == [], f"{name}.{arg}: path argument rewrote the request {leaked}"


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_bf_spec_required_body_fields_are_never_defaulted(monkeypatch, name):
    tool = _lz_TOOLS()[name]
    props = (tool.parameters or {}).get("properties") or {}
    required_args = set(tool.parameters.get("required") or [])
    args = sc.conformance_args(name)
    # This tool contract intentionally names the generated AP.
    up = uh.FakeUpstream(replay_recordings=name != "update_device_radio")
    await _call(monkeypatch, name, up, args=args)
    problems = []
    for s in up.writes():
        hit = _spec_operation(s.method, s.path)
        if hit is None or not isinstance(s.sent_json, dict):
            continue
        spec, _template, op = hit
        body = op.get("requestBody")
        if not body:
            continue
        body, _ = sc._resolve(spec, body)
        schema, _ = sc._resolve(
            spec, ((body.get("content") or {}).get("application/json") or {}).get("schema") or {}
        )
        for field_name in schema.get("required") or []:
            arg = _snake(field_name)
            if arg in props and arg not in required_args:
                problems.append(f"{field_name} (argument {arg} has a default)")
    assert problems == [], f"{name}: spec-required body fields filled in by default: {problems}"


def test_bg_union_policy_names_real_tools():
    assert set(_ARRAY_UNION) <= set(_lz_TOOLS())


@lazy_parametrize("name", lambda: _lz_ARRAY_ARG_TOOLS())
async def test_bg_explicit_empty_list_is_never_replaced(monkeypatch, name):
    for arg in _optional_array_args(name):
        keys = {arg, re.sub(r"_([a-z])", lambda m: m.group(1).upper(), arg)}
        # Where a given list travels in a JSON body, the empty list must arrive there as
        # []: a key dropped from the body would otherwise pass unnoticed.
        probe = uh.FakeUpstream()
        try:
            await _call(
                monkeypatch,
                name,
                probe,
                args={**tool_args.generated_args(_lz_TOOLS()[name]), arg: [_BG_PROBE]},
            )
        except ToolError:
            pass
        in_body = any(
            isinstance(s.sent_json, dict) and s.sent_json.get(key) == [_BG_PROBE]
            for s in probe.served
            for key in keys
        )
        up = uh.FakeUpstream()
        args = {**tool_args.generated_args(_lz_TOOLS()[name]), arg: []}
        try:
            await _call(monkeypatch, name, up, args=args)
        except ToolError:
            continue  # rejecting an empty list is the caller's error, not a substitution
        seen = []
        for s in up.served:
            body = s.sent_json if isinstance(s.sent_json, dict) else {}
            for key in keys:
                if key in body:
                    seen.append(body[key])
                    assert body[key] == [], f"{name}: {arg}=[] sent as {body[key]!r}"
        if in_body:
            assert seen, f"{name}: {arg}=[] was dropped from the body it travels in"


def test_bh_handoffs_are_swept():
    assert len(_lz_HANDOFFS()) >= 50


def test_bh_every_handoff_names_the_field_to_read():
    # "Get it from list_x" alone leaves the caller guessing which field holds the value
    # (reject_pending_device once said "Pending device id. Get it from
    # list_pending_devices." where pending devices have no id field at all).
    bare = [
        f"{where}: {m.group(0)}"
        for where, text in _all_descriptions()
        for m in _ANY_HANDOFF.finditer(text)
        if not m.group(2)
    ]
    assert bare == [], bare


@lazy_parametrize(("where", "source", "key"), lambda: _lz_HANDOFFS())
async def test_bh_handoff_paths_exist_in_the_source_result(monkeypatch, where, source, key):
    up = uh.FakeUpstream()
    payload = uh.result_payload(await _call(monkeypatch, source, up))
    if isinstance(payload, dict) and "result" in payload and len(payload) == 1:
        payload = payload["result"]
    if key == "":
        assert isinstance(payload, list), f"{where}: hand-off says {source} returns an array"
        return
    keys = set(payload) if isinstance(payload, dict) else set()
    assert key in keys, f"{where}: hand-off names {source} ({key}[]) but its result has {keys}"


@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), eligible=_eligible_bi_offset_drains_return_the_upstream_total
)
async def test_bi_offset_drains_return_the_upstream_total(monkeypatch, name):
    if name in NO_UPSTREAM or name in DERIVED or name in SELECT and name != "list_wan_interfaces":
        raise AssertionError("inapplicable case was not filtered before batching")
    if name in RAW_RELAY or name in ENUMERATING:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged")
    try:
        payload = uh.result_payload(await _call(monkeypatch, name, up))
    except ToolError:
        raise AssertionError("unexpected baseline call error") from None
    totals = _drained_totals(up)
    if not totals:
        raise AssertionError("inapplicable case was not filtered before batching")
    # Network Integration names it totalCount; the Mobility spec names it total
    totals_keys = ("totalCount", "total")
    returned = {v for k, vals in _all_keys(payload).items() if k in totals_keys for v in vals}
    assert totals & returned, f"{name}: upstream totalCount {totals} not returned"


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
def test_bj_quoted_body_values_match_the_spec_enum(name):
    text = _lz_TOOLS()[name].description or ""
    literals = list(_LITERAL.finditer(text))
    if not literals:
        return
    ops = [_spec_operation(r.method, r.path) for r in sc.captured(name)]
    ops = [o for o in ops if o is not None and o[2].get("requestBody")]
    bad = []
    for m in literals:
        prop, value = m.group(1), m.group(2)
        if re.search(r"[:\[]\s*\Z", text[: m.start()]):
            continue  # a nested object (the value of another key or a list item)
        allowed: set[str] = set()
        for spec, _t, op in ops:
            body, _ = sc._resolve(spec, op["requestBody"])
            schema = ((body.get("content") or {}).get("application/json") or {}).get("schema")
            allowed |= _enum_values(spec, schema, prop)
        if not allowed or value in allowed:
            continue
        start = max(text.rfind(". ", 0, m.start()), text.rfind("\n\n", 0, m.start()), 0)
        stops = [i for i in (text.find(". ", m.end()), text.find("\n\n", m.end())) if i >= 0]
        sentence = text[start : min(stops) if stops else len(text)]
        if re.search(r"reject|HTTP 400|unknown-type-id|invalid", sentence, re.I):
            continue
        bad.append(f"{prop}={value!r} (spec allows {sorted(allowed)})")
    assert bad == [], f"{name}: {bad}"


def test_bk_filter_examples_quote_string_operands():
    bad = []
    for where, text in _all_descriptions():
        for m in _FILTER_EXAMPLE.finditer(text):
            operand = m.group(1).strip()
            if (
                not operand
                or operand[0] in "'\""
                or re.fullmatch(r"[\d.,\s-]+|true|false|null", operand)
            ):
                continue
            bad.append(f"{where}: {m.group(0)}")
    assert bad == [], bad


def test_bk_instructions_attribute_radius_profiles_to_network_integration():
    radius = [ln for ln in _usage_workflows().splitlines() if "RADIUS" in ln]
    block = _usage_workflows()[_usage_workflows().index("RADIUS profiles (list") :][:400]
    assert radius
    assert "Site Manager" not in block, block
    assert "Network Integration" in block, block


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_aa_dry_run_sends_no_write_upstream(monkeypatch, name):
    """Under dry-run policy no write is sent AND the tool returns the preview.

    A tool that verifies its write (read-before / write / read-after) must return the
    preview rather than verify a write that never happened: raising "silent no-op" or
    reporting the write as unverified is the defect this guards against.
    """
    up = uh.FakeUpstream()
    res = await _call(monkeypatch, name, up, env={"UNIFI_WRITE_POLICY": "dry-run"})
    assert up.writes() == [], f"{name}: a write reached the transport under dry-run policy=1"
    payload = uh.result_payload(res)
    previews = _dry_run_previews(payload)
    assert previews, f"{name}: no dry-run preview in the result: {str(payload)[:300]}"
    for key in ("verified", "after", "readAfter", "noOp", "changed"):
        if isinstance(payload, dict) and key in payload:
            assert payload[key] in (None, {}), (
                f"{name}: dry-run result reports {key}={payload[key]}"
            )


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_aa_dry_run_result_never_reports_a_completed_write(monkeypatch, name):
    """Under dry-run policy no result says the write happened: no ``deleted: true``, no
    ``forgotten`` list, and a ``status`` string (when present) is ``"dry_run"``. A delete
    tool (one whose preview is a DELETE) says ``status: "dry_run"`` explicitly."""
    up = uh.FakeUpstream()
    res = await _call(monkeypatch, name, up, env={"UNIFI_WRITE_POLICY": "dry-run"})
    payload = uh.result_payload(res)
    claims = _completed_write_claims(payload)
    assert claims == [], f"{name}: dry-run result claims a completed write: {claims}"
    previews = _dry_run_previews(payload)
    # A delete tool, and the connector relay for every method (no exemption), says
    # status "dry_run" explicitly.
    if any(p["preview"]["method"] == "DELETE" for p in previews) or name in RAW_RELAY:
        assert isinstance(payload, dict) and payload.get("status") == "dry_run", (
            f"{name}: a dry-run result must report status 'dry_run': {str(payload)[:300]}"
        )


def test_aa_delete_tool_set_is_non_empty():
    assert len(_lz_DELETE_TOOLS()) >= 15, _lz_DELETE_TOOLS()


def test_aa_delete_contracts_cover_every_delete_tool():
    resolving = {name for name in _RESOLVING_WRITES if name.startswith("delete_")}
    assert resolving | set(_aa_extra_contracts()) == {*_lz_DELETE_TOOLS(), "unadopt_device"}


@tool_batches("name", lambda: [*_lz_DELETE_TOOLS(), "unadopt_device"])
async def test_aa_every_delete_tool_previews_a_delete_under_dry_run(monkeypatch, name):
    up = uh.FakeUpstream()
    payload = uh.result_payload(
        await _call(monkeypatch, name, up, env={"UNIFI_WRITE_POLICY": "dry-run"})
    )
    previews = [p["preview"] for p in _dry_run_previews(payload)]
    assert any(_is_delete_preview(p, name, up) for p in previews), (
        f"{name}: no DELETE (or v2 batch_delete POST) preview: {str(payload)[:300]}"
    )
    assert payload.get("status") == "dry_run" and payload.get("deleted") is not True, payload


@pytest.mark.parametrize("kind", ["bgp", "ospf"])
def test_aa_routing_fake_reflects_only_successful_target_deletes(kind):
    base = (
        f"https://example.test/v1/connector/consoles/{uh.HOST_ID}/proxy/network/v2/api/site/default"
    )
    other = base.replace("/site/default", "/site/other")
    collection = "/bgp/config/all" if kind == "bgp" else "/ospf/router"
    delete = "/bgp/config" if kind == "bgp" else f"/ospf/router/{uh.ARG_ID}"
    up = uh.FakeUpstream(replay_recordings=False)

    def get(url):
        return up(httpx.Request("GET", url)).json()

    assert uh.upstream_records(get(base + collection))
    if kind == "bgp":
        assert uh.upstream_records(get(base + "/bgp/config"))
    up.write_status = 403
    assert up(httpx.Request("DELETE", base + delete)).status_code == 403
    assert uh.upstream_records(get(base + collection))
    up.write_status = None
    assert up(httpx.Request("DELETE", base + delete)).is_success
    assert uh.upstream_records(get(base + collection)) == []
    assert uh.upstream_records(get(other + collection))


def test_aa_batch_delete_preview_rule_is_tool_route_and_body_defined():
    prefix = f"/v1/connector/consoles/{uh.HOST_ID}/proxy/network"
    path = prefix + "/v2/api/site/default/radius/users/batch_delete"
    assert _is_delete_preview({"method": "POST", "path": path, "body": ["record-a"]})
    assert not _is_delete_preview(
        {"method": "POST", "path": path.replace("delete", "update"), "body": ["record-a"]}
    )
    assert not _is_delete_preview(
        {"method": "POST", "path": prefix + "/api/s/default/rest/account", "body": ["record-a"]}
    )
    assert _is_delete_preview(
        {"method": "DELETE", "path": prefix + "/api/s/default/rest/routing/record-a"},
        "delete_static_route",
    )


def test_aa_delete_contracts_reject_a_wrong_method_body_or_query():
    """The lane delete contracts bind method, body and query, not only the path."""
    root = f"/v1/connector/consoles/{uh.HOST_ID}/proxy"
    backup = root + "/network/api/s/default/cmd/backup"
    good = {
        "method": "POST",
        "path": backup,
        "body": {"cmd": "delete-backup", "filename": "probe.png"},
    }
    assert _is_delete_preview(good, "delete_controller_backup")
    assert not _is_delete_preview({**good, "method": "DELETE"}, "delete_controller_backup")
    assert not _is_delete_preview(
        {**good, "body": {"cmd": "delete-backup", "filename": "other.png"}},
        "delete_controller_backup",
    )
    assert not _is_delete_preview({**good, "body": None}, "delete_controller_backup")
    args = tool_args.generated_args(_lz_TOOLS()["delete_recordings"])
    window = {"camera": args["camera_id"], "start": args["start"] * 1000, "end": args["end"] * 1000}
    video = {"method": "DELETE", "path": root + "/protect/api/video", "body": None}
    assert _is_delete_preview({**video, "params": window}, "delete_recordings")
    assert not _is_delete_preview(
        {**video, "params": {**window, "start": args["start"]}}, "delete_recordings"
    )
    assert not _is_delete_preview({**video, "params": None}, "delete_recordings")
    qos = root + "/network/v2/api/site/default/qos-rules/batch-delete"
    ids = tool_args.generated_args(_lz_TOOLS()["delete_qos_rule"])["body"]
    assert _is_delete_preview({"method": "POST", "path": qos, "body": ids}, "delete_qos_rule")
    assert not _is_delete_preview({"method": "POST", "path": qos, "body": []}, "delete_qos_rule")
    assert not _is_delete_preview({"method": "DELETE", "path": qos, "body": ids}, "delete_qos_rule")


def test_aa_every_delete_family_description_states_the_canonical_result_shape():
    """Every delete/remove/revoke result description names its exact public shape."""
    # The set is derived from the catalog: adding or removing a delete tool needs no count
    # edit here. Every tool named like a delete is in it, so none can sit outside the write set.
    named_like_delete = {name for name in _lz_TOOLS() if _is_delete_tool(name)}
    assert _lz_DELETION_TOOLS(), "no delete tool found in the catalog"
    assert set(_lz_DELETION_TOOLS()) == named_like_delete
    missing = [
        name
        for name in _lz_DELETION_TOOLS()
        if "Returns {deleted, message, response}" not in (_lz_TOOLS()[name].description or "")
    ]
    assert missing == []


@tool_batches("name", _lz_DELETION_TOOLS)
async def test_aa_every_delete_tool_returns_canonical_real_deletion_result(monkeypatch, name):
    """Every real delete/remove/revoke call returns ``deletion_result`` unchanged.

    The response member is the exact upstream body, including ``None`` for an empty
    successful Classic command. Additional warning metadata is permitted only under
    underscore-prefixed keys, never instead of the canonical result members.
    """
    upstream = uh.FakeUpstream()
    payload = uh.result_payload(
        await _call(monkeypatch, name, upstream, env={"UNIFI_WRITE_POLICY": "allow"})
    )
    assert isinstance(payload, dict), f"{name}: real delete result is not an object: {payload!r}"
    assert {"deleted", "message", "response"} <= set(payload), f"{name}: {payload!r}"
    assert {key for key in payload if not key.startswith("_")} == {"deleted", "message", "response"}
    assert payload["deleted"] is True, f"{name}: {payload!r}"
    assert isinstance(payload["message"], str) and payload["message"], f"{name}: {payload!r}"
    writes = upstream.writes()
    assert writes, f"{name}: expected a write request"
    assert payload["response"] in [write.body for write in writes], (
        f"{name}: response was rewritten instead of passing through an upstream body: {payload!r}"
    )


async def test_aa_delete_controller_backup_empty_classic_success_is_canonical(monkeypatch):
    upstream = uh.FakeUpstream(write_body="empty")
    payload = uh.result_payload(
        await _call(
            monkeypatch, "delete_controller_backup", upstream, env={"UNIFI_WRITE_POLICY": "allow"}
        )
    )
    assert payload["deleted"] is True
    assert payload["response"] is None


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_aa_every_delete_tool_returns_the_full_deletion_result_dry_run_shape(
    monkeypatch, name
):
    """A delete/remove/revoke tool's dry-run result is EXACTLY the ``deletion_result`` shape:
    ``{status: "dry_run", deleted: false, message, response}`` with the client preview under
    ``response``. Returning the bare client preview (``if is_dry_run_preview(r): return r``)
    has ``status`` but no ``deleted`` / ``message`` / ``response`` and is the defect this
    guards against. A tool qualifies by its name (delete_/bulk_delete_/remove_/revoke_/
    unadopt_).
    """
    up = uh.FakeUpstream()
    payload = uh.result_payload(
        await _call(monkeypatch, name, up, env={"UNIFI_WRITE_POLICY": "dry-run"})
    )
    if not _is_delete_tool(name):
        return
    assert isinstance(payload, dict), f"{name}: dry-run result is not an object: {payload!r}"
    assert payload.get("status") == "dry_run", f"{name}: status != 'dry_run': {str(payload)[:300]}"
    assert payload.get("deleted") is False, f"{name}: 'deleted' must be False: {str(payload)[:300]}"
    message = payload.get("message")
    assert isinstance(message, str) and message, f"{name}: missing dry-run message: {payload}"
    assert "response" in payload, f"{name}: missing 'response' (the client preview): {payload}"
    assert is_dry_run_preview(payload["response"]), (
        f"{name}: 'response' is not the client dry-run preview: {str(payload)[:300]}"
    )


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_aa_every_preview_carries_the_query_params_sent_without_dry_run(monkeypatch, name):
    """Every dry-run preview has a ``params`` key, and its value is the query string the
    same call sends upstream without dry-run (a filter, ``force``, zone ids...)."""
    up = uh.FakeUpstream()
    payload = uh.result_payload(
        await _call(monkeypatch, name, up, env={"UNIFI_WRITE_POLICY": "dry-run"})
    )
    previews = _dry_run_previews(payload)
    missing = [p["preview"] for p in previews if "params" not in p["preview"]]
    assert missing == [], f"{name}: preview without params: {missing}"
    live = uh.FakeUpstream()
    await _call(monkeypatch, name, live, env={"UNIFI_WRITE_POLICY": "allow"})
    # Distinct query strings: a paged query POST (the system log, the event lists) sends
    # one POST per page with the same query, while its dry-run previews only the first.
    sent = sorted({tuple(sorted(httpx.QueryParams(w.query).multi_items())) for w in live.writes()})
    assert sorted(set(_preview_param_sets(payload))) == sent, (
        f"{name}: preview params {_preview_param_sets(payload)} != sent query {sent}"
    )


def test_aa_no_description_denies_dry_run():
    claims = sorted(
        n for n, t in _lz_TOOLS().items() if _NO_DRY_RUN_CLAIM.search(_all_description_text(t))
    )
    assert claims == [], (
        f"descriptions claim there is no dry-run (dry-run policy applies): {claims}"
    )


async def test_aa_dry_run_holds_back_a_relayed_classic_cmd_stat(monkeypatch):
    """POST .../cmd/stat ({"cmd": "reset-dpi"}) is a command: dry-run never sends it."""
    up = uh.FakeUpstream()
    args = {
        "host": uh.HOST,
        "site": uh.SITE,
        "path": "network/api/s/{site}/cmd/stat",
        "body": {"cmd": "reset-dpi"},
    }
    await _call(
        monkeypatch, "fabric_connector_post", up, args, env={"UNIFI_WRITE_POLICY": "dry-run"}
    )
    sent = [s for s in up.served if s.method == "POST"]
    assert sent == [], f"cmd/stat reached the transport under dry-run policy=1: {sent}"


@pytest.mark.parametrize("method,suffix,body", _BAD_RADIUS_DELETES)
def test_radius_delete_preview_rejects_wrong_collection_action_method_or_body(
    method,
    suffix,
    body,
):
    prefix = f"/v1/connector/consoles/{uh.HOST_ID}/proxy/network"
    assert not _is_delete_preview({"method": method, "path": prefix + suffix, "body": body})


async def test_delete_network_invariant_rejects_another_collection(monkeypatch):
    async def wrong_call(*_args, **_kwargs):
        return {
            "status": "dry_run",
            "dryRun": True,
            "message": "DRY RUN - no upstream write was performed",
            "preview": {
                "method": "DELETE",
                "path": (
                    f"/v1/connector/consoles/{uh.HOST_ID}/proxy/network"
                    f"/integration/v1/sites/{uh.SITE_ID}/wifi/broadcasts/{uh.ARG_ID}"
                ),
                "body": None,
            },
        }

    monkeypatch.setattr(__name__ + "._call", wrong_call)
    monkeypatch.setattr(uh, "result_payload", lambda value: value)
    with pytest.raises(AssertionError):
        await test_aa_every_delete_tool_previews_a_delete_under_dry_run.__wrapped__(
            monkeypatch,
            "delete_network",
        )


def __getattr__(name: str):
    return _support.__getattr__(name)
