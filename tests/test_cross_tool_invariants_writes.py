"""Cross-tool invariants (writes): audit, search, caps, selectors, opt-outs and writes."""

from __future__ import annotations

from tests import _cross_tool_invariants_support as _support
from tests._cross_tool_invariants_support import (
    _AFFIRMATIVE_CLASSIC_WRITERS,
    _AREA_WRITE_OPT_OUTS,
    _BODYLESS_NO_OP,
    _KEYS,
    _LIST_DATA_WRITES,
    _NO_OP_STATUSES,
    _PINNED_PATH_ENUMS,
    _POISON_LABELS,
    _PYTHON_ERROR_SIGNATURES,
    _REC_CLIENTS,
    _REC_DEVICES,
    _SELECTORS,
    _STATUS_RE,
    AFFIRMATIVE_CLASSIC_WRITERS,
    AFFIRMATIVE_CLASSIC_WRITES,
    AUXILIARY,
    DERIVED,
    ENUMERATING,
    EVIDENCE_PRODUCT,
    FAMILY,
    MULTI_SOURCE_COMPOSITE,
    NO_UPSTREAM,
    PRIMARY_RESOLUTION,
    RAW_RELAY,
    SELECT,
    SITE_COUNTING_TOOLS,
    W_BODIES,
    ToolError,
    _advertises_object,
    _assert_by_key_is_answering,
    _audit_lines,
    _audits_path,
    _body_returned,
    _call,
    _call_capped,
    _connector,
    _contains_value,
    _eligible_c6_upstream_total_survives_a_drain,
    _eligible_n_transport_error_names_method_and_path,
    _eligible_o_total_count_never_invented,
    _eligible_r_one_keys_bad_shape_is_that_keys_error,
    _eligible_s_structured_output_valid_for_list_valued_upstream_bodies,
    _eligible_t_no_classic_tool_drops_meta,
    _eligible_x_non_object_body_is_never_wrapped,
    _eligible_y_cursor_cycle_and_missing_cursor_never_complete,
    _eligible_z_multi_page_drain_returns_each_record_once,
    _evidence_problems,
    _evidence_write_body_problems,
    _IdlessRecordUpstream,
    _internal_failure,
    _invented_wraps,
    _is_aggregation,
    _lz_AREA_C_READ_TOOLS,
    _lz_AREA_C_WRITE_TOOLS,
    _lz_KEY_ROUTED_WRITE_TOOLS,
    _lz_NO_OP_CAPABLE_TOOLS,
    _lz_OPT_OUT_WRITE_TOOLS,
    _lz_PROTECT_COLLECTORS,
    _lz_READ_TOOLS,
    _lz_TOOLS,
    _lz_W_READ_TOOLS,
    _lz_W_WRITE_TOOLS,
    _lz_WRITE_TOOLS,
    _MetaProbeUpstream,
    _multi_key_candidates,
    _probe_counts,
    _ProtocolWriteBodyUpstream,
    _reported_totals,
    _result_totals,
    _status,
    _total_counts,
    _two_key_hosts,
    _unknown_for,
    _write_sequence,
    class_axis,
    json,
    jsonschema,
    lazy_parametrize,
    mask_path,
    pytest,
    re,
    route_secrets,
    scrub,
    server,
    tool_args,
    tool_batches,
    uh,
)


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_n_every_write_attempt_is_audited(monkeypatch, tmp_path, name):
    log = tmp_path / "audit.log"
    env = {"UNIFI_AUDIT_LOG": str(log), "UNIFI_AUDIT_LOG_FORMAT": "text"}
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up, env=env)
    lines = _audit_lines(log)
    assert up.writes(), f"{name}: no write reached the upstream (property vacuous)"
    for w in up.writes():
        assert any(f"method={w.method}" in ln and _audits_path(ln, w.path) for ln in lines), (
            f"{name}: successful {w.method} {w.path} not audited"
        )
    # a failed write is audited too: only the write verb fails (reads succeed), so every
    # write tool, a read-before one included, really sends its write
    log.unlink(missing_ok=True)
    failing = uh.FakeUpstream(write_status=500, error_body='{"code":"boom"}')
    if name in RAW_RELAY:  # the relay reports an upstream 4xx/5xx as status, by design
        await _call(monkeypatch, name, failing, env=env)
    else:
        with pytest.raises(ToolError):
            await _call(monkeypatch, name, failing, env=env)
    lines = _audit_lines(log)
    assert failing.writes(), f"{name}: no failing write was sent (property vacuous)"
    for w in failing.writes():
        assert any(_audits_path(ln, w.path) and "http_500" in ln for ln in lines), (
            f"{name}: failed {w.method} {w.path} not audited"
        )


@tool_batches(
    "name", lambda: sorted(_lz_TOOLS()), eligible=_eligible_n_transport_error_names_method_and_path
)
async def test_n_transport_error_names_method_and_path(monkeypatch, tmp_path, name):
    from unifi_fabric.client import is_write_request

    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    log = tmp_path / "audit.log"
    up = uh.FakeUpstream(transport_error=True, error_resolution=name in PRIMARY_RESOLUTION)
    try:
        res = await _call(
            monkeypatch,
            name,
            up,
            env={"UNIFI_AUDIT_LOG": str(log), "UNIFI_AUDIT_LOG_FORMAT": "text"},
        )
    except ToolError as exc:
        msg = str(exc)
        args = tool_args.generated_args(_lz_TOOLS()[name])
        secrets = route_secrets.tool_call_secrets(name, args)
        failed = [s for s in up.served if s.status == 0]
        assert failed, name
        # Transport errors preserve caller-supplied path values unless opt-in redaction is
        # enabled; audit records below remain independently scrubbed.
        assert any(f.method in msg and f.path in msg for f in failed), (
            f"{name}: transport error lacks method/path: {msg[:300]}"
        )
        for f in failed:
            if is_write_request(f.method, f.path, f.sent_json):
                audited = mask_path(scrub(f.path, secrets))
                assert any(f"path={audited}" in ln for ln in _audit_lines(log)), (
                    f"{name}: write that failed at the transport was not audited"
                )
        return
    text = uh.all_strings(uh.result_payload(res))
    args = tool_args.generated_args(_lz_TOOLS()[name])
    secrets = route_secrets.tool_call_secrets(name, args)
    failed = [s for s in up.served if s.status == 0]
    assert any(s.path in text for s in failed), (
        f"{name}: transport failure swallowed without method/path: {text[:300]}"
    )
    if secrets:
        assert not any(s in text for s in secrets), f"{name}: transport result leaks a secret"


@class_axis(
    "name",
    lambda: _lz_READ_TOOLS(),
    variant=lambda: ["upstream_sends_no_total", "capped_drain"],
    eligible=_eligible_o_total_count_never_invented,
)
async def test_o_total_count_never_invented(monkeypatch, name, variant):
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged", omit_total=variant == "upstream_sends_no_total")
    env = {"UNIFI_PAGINATE_MAX_PAGES": "2"} if variant == "capped_drain" else None
    try:
        res = await _call(monkeypatch, name, up, env=env)
    except ToolError:
        return  # error reporting is covered by (c)/(h)
    reported = {
        s.body.get("totalCount")
        for s in up.served
        if isinstance(s.body, dict) and isinstance(s.body.get("totalCount"), int)
    }
    for value in _total_counts(uh.result_payload(res)):
        assert value is None or value in reported, (
            f"{name}: totalCount {value!r} is not a total the upstream reported "
            f"({sorted(reported) or 'none reported'})"
        )


@pytest.mark.parametrize(
    ("fixture", "field"),
    [
        (_REC_DEVICES, "macAddress"),
        (_REC_DEVICES, "ipAddress"),
        (_REC_CLIENTS, "macAddress"),
        (_REC_CLIENTS, "ipAddress"),
    ],
)
async def test_p_search_matches_recorded_integration_fields(monkeypatch, fixture, field):
    record = fixture["body"]["data"][0]
    query = str(record[field]).upper()  # matching is case-insensitive
    up = uh.FakeUpstream()
    payload = uh.result_payload(
        await _call(monkeypatch, "search_across_sites", up, {"query": query})
    )
    assert any(uh.strip_additive(m, record) == record for m in payload["data"]), (
        f"search on recorded {field} {query!r} did not return the record verbatim"
    )


async def test_p_search_null_field_never_matches_none(monkeypatch):
    up = uh.FakeUpstream()
    payload = uh.result_payload(
        await _call(monkeypatch, "search_across_sites", up, {"query": "none"})
    )
    searched = ("name", "macAddress", "ipAddress", "mac", "ip", "model", "hostname")
    candidates = [
        r
        for s in up.served
        if not s.resolution and s.method == "GET"
        for r in uh.upstream_records(s.body)
        if isinstance(r, dict) and any(r.get(f) is None for f in searched)
    ]
    assert candidates, "no searched record has a null field (property vacuous)"
    for match in payload["data"]:
        values = [str(match.get(f)) for f in searched if match.get(f) is not None]
        assert any("none" in v.lower() for v in values), f"spurious match: {match}"


@pytest.mark.parametrize("name", SITE_COUNTING_TOOLS)
async def test_q_capped_site_is_incomplete_not_failed(monkeypatch, name):
    up = uh.FakeUpstream(mode="paged")
    payload = uh.result_payload(
        await _call(monkeypatch, name, up, env={"UNIFI_PAGINATE_MAX_PAGES": "2"})
    )
    assert payload.get("incomplete") is True, f"{name}: capped site list not flagged"
    assert payload["_sitesFailed"] == 0, f"{name}: a capped site was counted as failed"
    assert payload["_sitesIncomplete"] >= 1, f"{name}: capped site not counted incomplete"
    total = payload.get("_sitesSearched", payload.get("_sitesQueried"))
    assert (
        payload["_sitesSucceeded"] + payload["_sitesFailed"] + payload["_sitesIncomplete"] == total
    ), f"{name}: site counts do not add up: {payload}"
    assert "errors" not in payload or not any("incomplete" in str(e) for e in payload["errors"]), (
        f"{name}: a capped site was reported as an error"
    )


@tool_batches(
    "name",
    _multi_key_candidates,
    member=_is_aggregation,
    eligible=_eligible_r_one_keys_bad_shape_is_that_keys_error,
)
async def test_r_one_keys_bad_shape_is_that_keys_error(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts(), junk_keys=frozenset({"k-beta"}))
    try:
        payload = uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
    except ToolError as exc:
        pytest.fail(f"{name}: one key's bad shape failed the whole call: {exc}")
    if not any(s.api_key == "k-beta" and s.path in uh.JUNK_PATHS for s in up.served):
        raise AssertionError("inapplicable case was not filtered before batching")
    text = uh.all_strings(payload)
    assert "beta" in text and "str" in text, f"{name}: beta's bad shape not reported: {text[:300]}"
    assert payload.get("_key_labels") == ["alpha"], f"{name}: {payload.get('_key_labels')}"
    _assert_by_key_is_answering(name, payload)
    # The records alpha's own (non-resolution) reads were served, by their probe: a
    # generated device record names no console (its hostId is ARG_ID), so the console id
    # alone cannot show that alpha's devices came back.
    alpha_probes = {
        rec["probe"]
        for s in up.served
        if s.api_key == "k-alpha" and not s.resolution
        for rec in uh.upstream_records(s.body)
        if isinstance(rec, dict) and isinstance(rec.get("probe"), str)
    }
    assert (
        uh.HOST_ID in text
        or name in {"search_device_fleet", "search_across_sites", "get_fleet_summary"}
        or any(uh.HOST_ID in s.path for s in up.served)
        or any(probe in text for probe in alpha_probes)
    ), f"{name}: alpha key data missing"


@tool_batches(
    "name",
    lambda: sorted(_lz_TOOLS()),
    eligible=_eligible_s_structured_output_valid_for_list_valued_upstream_bodies,
)
async def test_s_structured_output_valid_for_list_valued_upstream_bodies(monkeypatch, name):
    """The harness serves the real list-valued shapes: Classic ``{meta, data: [...]}`` for
    reads AND writes, v2 bare arrays. A tool that advertises an object output schema must
    return an object (its structured content validates against that schema); it must
    never hand a list to FastMCP under a ``dict`` return type, which only surfaces AFTER
    a write has been applied (FastMCP: "structured_content must be a dict")."""
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream()
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError:
        return  # an error is a failure mode tested elsewhere, never a shape violation
    meta = getattr(res, "meta", None) or {}
    tool = _lz_TOOLS()[name]
    if _advertises_object(tool):
        assert not (meta.get("fastmcp") or {}).get("wrap_result"), (
            f"{name}: advertises an object result but returned a list "
            f"({str(res.structured_content)[:160]})"
        )
    if tool.output_schema is not None and res.structured_content is not None:
        jsonschema.validate(res.structured_content, tool.output_schema)


@pytest.mark.parametrize("name", _LIST_DATA_WRITES)
async def test_s_list_valued_write_response_through_a_real_fastmcp_client(monkeypatch, name):
    """Regression on the wire: a Classic write answered with ``{meta, data: [...]}`` is
    delivered to a real FastMCP client as that object (meta kept), not as an error raised
    after the write was applied."""
    from fastmcp import Client

    up = uh.FakeUpstream()
    for k, v in tool_args.TOOL_ENV.get(name, {}).items():
        monkeypatch.setenv(k, v)
    uh.install(monkeypatch, up, tool_mode="full")
    async with Client(server.mcp) as mcp_client:
        res = await mcp_client.call_tool(name, tool_args.generated_args(_lz_TOOLS()[name]))
    assert not res.is_error
    write = [s for s in up.served if s.method in ("POST", "PUT")]
    assert len(write) == 1 and isinstance(write[0].body["data"], list)
    assert res.structured_content == write[0].body


@tool_batches("name", lambda: sorted(_lz_TOOLS()), eligible=_eligible_t_no_classic_tool_drops_meta)
async def test_t_no_classic_tool_drops_meta(monkeypatch, name):
    """Envelope pass-through: every Classic REST tool and every
    stat read returns the controller's ``{"meta", "data"}`` body verbatim — selections narrow
    ``data``, projections carry ``meta`` — so the upstream ``meta`` of every Classic answer
    that is part of the result contract appears in the result unchanged."""
    if name in NO_UPSTREAM or name in DERIVED:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = _MetaProbeUpstream()
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError:
        return
    payload = uh.result_payload(res)
    contract = [
        s
        for s in up.served
        if 200 <= s.status < 300
        and not s.resolution
        and uh.family(s.path) == "classic"
        and isinstance(s.body, dict)
        and "meta" in s.body
        and not (s.method == "GET" and any(a in s.path for a in AUXILIARY.get(name, ())))
        and not (name in _lz_WRITE_TOOLS() and s.method == "GET")
    ]
    for s in contract:
        assert _contains_value(payload, "meta", s.body["meta"]), (
            f"{name}: dropped the Classic meta of {s.method} {s.path}"
        )


@pytest.mark.parametrize("name", sorted(_SELECTORS))
async def test_u_unknown_selector_fails_listing_the_valid_choices(monkeypatch, name):
    """An id that matches nothing fails fast naming every valid choice from the list it was
    matched against — never a bare "not found", never a silent first match."""
    arg, ident = _SELECTORS[name]
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), arg: _unknown_for(name, arg)}
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, args)
    msg = str(exc.value)
    listed = [
        rec.get(ident)
        for s in up.served
        if 200 <= s.status < 300 and not s.resolution and s.method == "GET"
        for rec in uh.upstream_records(s.body)
        if isinstance(rec, dict) and rec.get(ident)
    ]
    assert listed, f"{name}: harness served no records to choose from"
    missing = [v for v in listed if str(v) not in msg]
    assert missing == [], f"{name}: error does not list valid choices {missing[:3]}: {msg[:300]}"


def test_u_selector_policy_names_real_tools():
    assert set(_SELECTORS) <= set(_lz_TOOLS())


def test_v_opt_out_areas_have_write_tools_and_read_only_areas_have_none():
    covered = {FAMILY[n] for n in _lz_OPT_OUT_WRITE_TOOLS()}
    assert covered <= set(_AREA_WRITE_OPT_OUTS), covered
    for switch in _connector.switches.AREA_WRITE_SWITCHES:
        assert any(switch.governs(family) for family in covered), switch.env
    # Every write tool's family is governed by an area switch or is one of the families
    # without an area opt-out. InnerSpace has write tools, governed by
    # family:innerspace=deny (it is in the table above).
    ungoverned = {"site_manager", "connector"}
    stray = [
        n
        for n in _lz_WRITE_TOOLS()
        if FAMILY.get(n) not in ungoverned
        and not any(s.governs(FAMILY.get(n)) for s in _connector.switches.AREA_WRITE_SWITCHES)
    ]
    assert any(FAMILY.get(n) == "innerspace" for n in _lz_WRITE_TOOLS())
    assert stray == [], stray


@tool_batches("name", lambda: _lz_OPT_OUT_WRITE_TOOLS())
async def test_v_area_opt_out_refuses_before_any_upstream_call(monkeypatch, name):
    env_var = _AREA_WRITE_OPT_OUTS[FAMILY[name]]
    up = uh.FakeUpstream()
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, env=tool_args.optout_env(env_var))
    assert env_var in str(exc.value), f"{name}: {exc.value}"
    assert up.served == [], f"{name}: upstream called before the opt-out refused: {up.served}"


def test_affirmative_classic_writes_are_registered_write_tools():
    """Every name in the set is a registered write tool: a stray string or a read tool in it
    would never be exercised (the test selects from the write set) and would pass unnoticed."""
    stray = sorted(set(AFFIRMATIVE_CLASSIC_WRITES) - set(_lz_W_WRITE_TOOLS()))
    assert stray == [], f"not registered write tools: {stray}"


@class_axis("name", lambda: _lz_W_WRITE_TOOLS(), body=lambda: W_BODIES)
async def test_w_write_body_returned_verbatim_never_raised(monkeypatch, name, body):
    up = _ProtocolWriteBodyUpstream(write_body=body)
    # The AP configuration writer requires affirmative Classic success. Existing
    # pass-through Classic writers still exercise the original bare-body contract.
    up.affirmative_classic = name in (
        {"start_spectrum_scan"}
        | AFFIRMATIVE_CLASSIC_WRITES
        | AFFIRMATIVE_CLASSIC_WRITERS
        | _AFFIRMATIVE_CLASSIC_WRITERS
    )
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError as exc:
        if up.writes():
            pytest.fail(f"{name}: an applied write was reported as failed: {exc}")
        raise
    assert up.writes(), f"{name}: no write reached the transport"
    payload = uh.result_payload(res)
    expected = uh.DECODED_BODIES[body]
    if name in EVIDENCE_PRODUCT:
        # a derived write returns a document, not the body: the body is carried verbatim in
        # the failed source, and the applied write is never reported as raised
        problems = _evidence_write_body_problems(payload, expected, up.writes()[0])
        assert problems == [], f"{name}: " + "; ".join(problems)
        return
    if up.affirmative_classic and uh.family(up.writes()[0].path) == "classic":
        expected = {"meta": {"rc": "ok"}, "data": expected}
        if name in AFFIRMATIVE_CLASSIC_WRITES:
            # additive ``_`` keys only (a verifying writer's _verified / _readAfterError)
            payload = uh.strip_additive(payload, expected)
    assert _body_returned(payload, expected), f"{name}: body {expected!r} not returned: {payload!r}"


@class_axis("name", lambda: _lz_W_READ_TOOLS(), body=lambda: W_BODIES)
async def test_w_read_non_object_body_never_an_internal_failure(monkeypatch, name, body):
    up = uh.FakeUpstream(get_body=body)
    try:
        await _call(monkeypatch, name, up)
    except ToolError as exc:
        why = _internal_failure(exc)
        assert why is None, f"{name}: {why}: {str(exc)[:300]}"


@class_axis("name", lambda: _lz_W_WRITE_TOOLS(), body=lambda: W_BODIES)
async def test_w_write_read_before_non_object_body_is_actionable(monkeypatch, name, body):
    """The GETs a write makes (resolution, read-before, read-after) answered with a
    non-object body: the write fails before sending anything with an actionable shape
    error, or completes; never a Python attribute/type error."""
    up = uh.FakeUpstream(get_body=body)
    try:
        await _call(monkeypatch, name, up)
    except ToolError as exc:
        why = _internal_failure(exc)
        assert why is None, f"{name}: {why}: {str(exc)[:300]}"
        assert not up.writes(), f"{name}: an applied write was reported as failed: {exc}"


def test_w_covers_every_tool():
    assert set(_lz_W_WRITE_TOOLS()) | set(_lz_W_READ_TOOLS()) | set(NO_UPSTREAM) == set(_lz_TOOLS())


@class_axis(
    "name",
    lambda: sorted(n for n in _lz_TOOLS() if n not in NO_UPSTREAM),
    shape=lambda: uh.ITEM_SHAPES,
)
async def test_w_list_of_scalars_or_nulls_never_a_bare_python_exception(monkeypatch, name, shape):
    """Every JSON GET a tool makes (the /v1/hosts, /v1/sites and console site lists
    included) answers its record list as bare scalars, or with null entries among the
    records: the tool passes it through, skips what it cannot use, or raises an actionable
    shape error; never a Python attribute/type/key/index error, and a write it already
    applied is never reported as failed."""
    up = uh.FakeUpstream(item_shape=shape)
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError as exc:
        why = _internal_failure(exc)
        assert why is None, f"{name}: {why}: {str(exc)[:300]}"
        assert not up.writes(), f"{name}: an applied write was reported as failed: {exc}"
        return
    # A per-item / per-site / per-key error reported inside a result is never a bare
    # Python exception text either.
    text = uh.all_strings(uh.result_payload(res))
    leaked = [sig for sig in _PYTHON_ERROR_SIGNATURES if sig in text]
    assert leaked == [], f"{name}: a Python exception surfaced in the result: {leaked}"


@class_axis(
    "name",
    lambda: sorted(n for n in _lz_TOOLS() if n not in NO_UPSTREAM),
    shape=lambda: uh.FIELD_SHAPES,
)
async def test_w_wrong_typed_record_fields_never_a_bare_python_exception(monkeypatch, name, shape):
    """Every record of every JSON GET carries wrong-typed fields (an int or a list
    where a string is expected, a string where an object is expected: meta=123, a numeric
    hostId, status=["a"], ...). The tool passes them through or raises an actionable
    shape error; never a bare Python exception, and an applied write is never reported
    as failed."""
    up = uh.FakeUpstream(item_shape=shape)
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError as exc:
        why = _internal_failure(exc)
        assert why is None, f"{name}: {why}: {str(exc)[:300]}"
        assert not up.writes(), f"{name}: an applied write was reported as failed: {exc}"
        return
    text = uh.all_strings(uh.result_payload(res))
    leaked = [sig for sig in _PYTHON_ERROR_SIGNATURES if sig in text]
    assert leaked == [], f"{name}: a Python exception surfaced in the result: {leaked}"


@class_axis(
    "name",
    lambda: sorted(n for n in _lz_TOOLS() if n not in NO_UPSTREAM),
    scope=lambda: ["every-read", "own-reads"],
    shape=lambda: uh.PAGING_SHAPES,
)
async def test_w_wrong_typed_paging_controls_are_shape_errors(monkeypatch, name, shape, scope):
    """Every JSON GET (every list and drain path: the enumeration lists, the
    cursor / offset / links / Carrier-cursor drains, collectors, and the read-before /
    read-after of write tools) answers its pagination controls wrong-typed (an int or
    list ``nextToken``, a string or list ``totalCount`` / ``total``, a ``links`` that is
    not an object or a non-string ``links.next``, a non-string ``meta.nextCursor``, a
    non-boolean ``meta.hasMore``; ``offset`` / ``limit`` / ``count`` too). A consumed
    control is a ResponseShapeError naming it - raised, or reported in the result for
    the key / site / item it belongs to; never a bare Python exception, never a drain
    that ignores it and reports success, and an applied write is never reported failed.
    ``own-reads`` keeps the enumeration lists well-typed so each tool's own drains (and
    a write tool's read-before / read-after) are the ones poisoned.
    """
    up = uh.FakeUpstream(mode="paged", paging_shape=shape, paging_resolution=scope == "every-read")
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError as exc:
        why = _internal_failure(exc)
        assert why is None, f"{name}: {why}: {str(exc)[:300]}"
        assert not up.writes(), f"{name}: an applied write was reported as failed: {exc}"
        msg = str(exc)
        if "Unexpected response shape" in msg:
            assert any(f"{f} of GET" in msg for f in _POISON_LABELS), f"{name}: {msg[:300]}"
        return
    text = uh.all_strings(uh.result_payload(res))
    leaked = [sig for sig in _PYTHON_ERROR_SIGNATURES if sig in text]
    assert leaked == [], f"{name}: a Python exception surfaced in the result: {leaked}"
    consumed = up.poisoned & set(uh.CONSUMED_PAGING_FIELDS)
    # A tool returning one upstream body verbatim (a non-list read such as the
    # recognition counts, or a relay) consumes no control: pass-through is allowed.
    payload = uh.result_payload(res)
    verbatim = any(payload == x.body for x in up.served if 200 <= x.status < 300)
    if consumed and name not in RAW_RELAY and not verbatim:
        if name in {"list_clients", "list_all_clients"}:
            # The reviewed connected-client gather preserves its incomplete read
            # instead of raising. It must name the bad total and exclude the page.
            assert payload["data"] == []
            if name == "list_clients":
                assert payload["incomplete"] is True and payload["_drainComplete"] is False
            else:
                assert payload["_sitesIncomplete"] and payload["_sitesSucceeded"] == 0
            assert any(f"invalid total ({field})" in text for field in consumed)
        else:
            assert any(f"{f} of GET" in text for f in _POISON_LABELS), (
                f"{name}: wrong-typed {sorted(consumed)} served, yet the tool succeeded without "
                f"a shape error naming it: {text[:300]}"
            )


@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), eligible=_eligible_x_non_object_body_is_never_wrapped
)
async def test_x_non_object_body_is_never_wrapped(monkeypatch, name):
    if name in MULTI_SOURCE_COMPOSITE:
        raise AssertionError("inapplicable case was not filtered before batching")
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(scalar_body=True)
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError:
        return
    if not any(s.body == "probe-scalar" for s in up.served):
        return  # binary endpoints keep answering bytes
    hits = _invented_wraps(uh.result_payload(res), "probe-scalar")
    assert hits == [], f"{name}: a bare upstream value was wrapped under {hits}"


@class_axis(
    "name",
    lambda: _lz_READ_TOOLS(),
    mode=lambda: ["cursor_cycle", "missing_cursor"],
    eligible=_eligible_y_cursor_cycle_and_missing_cursor_never_complete,
)
async def test_y_cursor_cycle_and_missing_cursor_never_complete(monkeypatch, name, mode):
    if name in NO_UPSTREAM or name in RAW_RELAY:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged", **{mode: True})
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError:
        return
    uses_cursor = any(
        not s.resolution
        and isinstance(s.body, dict)
        and isinstance(s.body.get("meta"), dict)
        and "hasMore" in s.body["meta"]
        for s in up.served
    ) or (
        # A cycling Site Manager nextToken list the tool returns or enumerates (a tool
        # that only resolves a name against it may stop at the first page).
        mode == "cursor_cycle"
        and any(
            s.path in uh.NEXT_TOKEN_PATHS
            and "nextToken=pA" in s.query
            and (
                not s.resolution
                or name in ENUMERATING
                or s.path.endswith(PRIMARY_RESOLUTION.get(name, "\0"))
            )
            for s in up.served
        )
    )
    if not uses_cursor:
        return  # the tool's upstream does not use a cursor protocol
    # a verbatim upstream envelope carries the underscore marker instead (no key is
    # added to an upstream body except a ``_``-prefixed one)
    text = uh.all_strings(uh.result_payload(res))
    assert '"incomplete": true' in text or '"_incomplete": true' in text, (
        f"{name}: a {mode} drain was presented as complete"
    )


@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), eligible=_eligible_z_multi_page_drain_returns_each_record_once
)
async def test_z_multi_page_drain_returns_each_record_once(monkeypatch, name):
    if name in NO_UPSTREAM or name in DERIVED:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged")
    payload = uh.result_payload(await _call(monkeypatch, name, up))
    dupes = {p: n for p, n in _probe_counts(payload).items() if n > 1}
    assert not dupes, f"{name}: records returned more than once: {sorted(dupes)[:5]}"


@pytest.mark.parametrize("name", ["search_across_sites", "list_all_clients"])
async def test_z_console_visible_to_two_keys_is_read_once(monkeypatch, name):
    shared = {"k-alpha": [uh.HOST_RECORD], "k-beta": [uh.HOST_RECORD]}
    up = uh.FakeUpstream(mode="paged", hosts_by_key=shared)
    payload = uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
    dupes = {p: n for p, n in _probe_counts(payload).items() if n > 1}
    assert not dupes, f"{name}: a console seen by two keys returned records twice"
    assert payload["_count"] > 0, f"{name}: the shared console's records were dropped"


def test_c1_path_enum_values_named_in_descriptions_are_in_the_spec():
    from unifi_fabric.argument_errors import _example_from_description

    bad: list[str] = []
    checked = 0
    for name, tool in _lz_TOOLS().items():
        props = tool.parameters.get("properties") or {}
        for pname, allowed in _PINNED_PATH_ENUMS.items():
            if pname not in props:
                continue
            checked += 1
            text = str(props[pname].get("description") or "") + "\n" + (tool.description or "")
            named = set(re.findall(r"'([A-Za-z0-9][A-Za-z0-9_-]*)'", text))
            bad += [f"{name}.{pname}: '{v}' not in {sorted(allowed)}" for v in named - allowed]
            example = _example_from_description(tool.description or "")
            if example is not None and pname in json.loads(example):
                value = json.loads(example)[pname]
                if value not in allowed:
                    bad.append(f"{name}: example {pname}={value!r} not in {sorted(allowed)}")
    assert checked >= 2, "no tool takes a pinned path-enum parameter"
    assert bad == [], bad


@tool_batches("name", lambda: _lz_AREA_C_WRITE_TOOLS())
async def test_c2_statuses_returned_are_advertised_and_advertised_no_ops_reachable(
    monkeypatch, name
):
    seq = await _write_sequence(monkeypatch, name)
    advertised = set(_STATUS_RE.findall(_lz_TOOLS()[name].description or ""))
    observed = {
        _status(r)
        for r in seq["results"]
        if _status(r) is not None and _status(r) not in seq["upstream_statuses"]
    }
    if name in RAW_RELAY:
        # Private relay wrappers preserve numeric HTTP status rather than inventing
        # tool-owned string status labels. The upstream status contract is explicit.
        assert observed and all(type(status) is int for status in observed), (
            f"{name}: connector status must remain a numeric HTTP status: {observed}"
        )
        assert "status" in (_lz_TOOLS()[name].description or "").lower(), (
            f"{name}: the numeric upstream status contract is undocumented"
        )
        return
    assert observed <= advertised, f"{name}: returns {observed - advertised} undocumented"
    promised = advertised & _NO_OP_STATUSES
    if promised:
        assert _status(seq["results"][1]) in promised, (
            f"{name}: advertises {promised} but repeating an applied write returned "
            f"{_status(seq['results'][1])!r}"
        )
        assert seq["writes"][1] == 0, f"{name}: a no-op still sent a write"


async def test_c3_update_tools_share_one_result_shape_per_family(monkeypatch):
    by_family: dict[str, dict[str, set[frozenset[str]]]] = {}
    for name in _lz_AREA_C_WRITE_TOOLS():
        if not name.startswith("update_"):
            continue
        seq = await _write_sequence(monkeypatch, name)
        fam = by_family.setdefault(FAMILY[name], {"updated": set(), "no_op": set()})
        for payload in seq["results"][:2]:
            st = _status(payload)
            # The shape is the tool-owned keys; ``_``-prefixed keys are per-tool additive
            # context (update_protect_device_settings' documented _route), never shape.
            keys = frozenset(k for k in payload if not k.startswith("_")) if st else frozenset()
            if st == "updated":
                fam["updated"].add(keys)
            elif st in _NO_OP_STATUSES:
                fam["no_op"].add(keys | {f"status={st}"})
    assert set(by_family) >= {"protect", "mobility"}, by_family
    bad = {
        f"{fam}.{kind}": sorted(sorted(s) for s in variants)
        for fam, kinds in by_family.items()
        for kind, variants in kinds.items()
        if len(variants) > 1
    }
    assert bad == {}, f"update tools of one family return different shapes: {bad}"


@tool_batches("name", lambda: _lz_NO_OP_CAPABLE_TOOLS())
async def test_c4_a_different_sent_value_is_never_a_no_op(monkeypatch, name):
    seq = await _write_sequence(monkeypatch, name)
    if not seq["changed"]:
        assert name in _BODYLESS_NO_OP, f"{name}: no sent value to change"
        return
    third = seq["results"][2]
    assert _status(third) not in _NO_OP_STATUSES and seq["writes"][2] >= 1, (
        f"{name}: a changed sent value was answered with {third!r} and no write"
    )


def test_c4_covers_the_no_op_capable_tools():
    assert "suspend_carrier_subscriber" in _lz_NO_OP_CAPABLE_TOOLS()
    assert set(_BODYLESS_NO_OP) <= set(_lz_NO_OP_CAPABLE_TOOLS())
    assert len(_lz_NO_OP_CAPABLE_TOOLS()) >= 15, _lz_NO_OP_CAPABLE_TOOLS()


@tool_batches("name", lambda: _lz_OPT_OUT_WRITE_TOOLS())
def test_c5_descriptions_put_the_opt_out_first(name):
    text = " ".join((_lz_TOOLS()[name].description or "").split())
    assert "kill-switch" not in text.lower(), f"{name}: says kill-switch, not the opt-out"
    env_var = _AREA_WRITE_OPT_OUTS[FAMILY[name]]
    read_before = text.lower().find("read-before")
    if read_before == -1 or "Guarded" not in text:
        return
    opt_out = min((i for i in (text.find(env_var), text.find("opt-out")) if i != -1), default=-1)
    assert opt_out != -1 and opt_out < read_before, (
        f"{name}: the guarded order lists read-before before the {env_var} opt-out"
    )


@class_axis(
    "name",
    lambda: _lz_AREA_C_READ_TOOLS(),
    capped=lambda: [False, True],
    eligible=_eligible_c6_upstream_total_survives_a_drain,
)
async def test_c6_upstream_total_survives_a_drain(monkeypatch, name, capped):
    if name in DERIVED or name in SELECT:
        raise AssertionError("inapplicable case was not filtered before batching")
    if capped:
        res, up = await _call_capped(
            monkeypatch,
            name,
            lambda: uh.FakeUpstream(mode="paged"),
            {"UNIFI_PAGINATE_MAX_PAGES": "1"},
        )
    else:
        up = uh.FakeUpstream(mode="paged")
        res = await _call(monkeypatch, name, up)
    payload = uh.result_payload(res)
    reported = _reported_totals(up)
    if not reported:
        return  # this upstream reports no total
    assert reported & _result_totals(payload), (
        f"{name}: upstream reported total {sorted(reported)} but the result carries none"
        + (" (capped drain)" if capped else "")
    )


@lazy_parametrize("name", lambda: _lz_PROTECT_COLLECTORS())
async def test_c7_collector_never_silently_skips_an_idless_record(monkeypatch, name):
    import unifi_fabric.families.protect.protect as protect_mod

    async def _no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(protect_mod, "_sleep", _no_sleep)
    # Generated data: the id-less record is added to generated list answers, and a
    # replayed capture never passes through _generic.
    up = _IdlessRecordUpstream(replay_recordings=False)
    payload = uh.result_payload(await _call(monkeypatch, name, up))
    served = [
        rec["name"]
        for s in up.served
        if s.method == "GET" and isinstance(s.body, list)
        for rec in s.body
        if isinstance(rec, dict) and str(rec.get("name", "")).startswith("idless-probe")
    ]
    assert served, f"{name}: harness served no id-less record"
    if name in EVIDENCE_PRODUCT:
        # the document keeps no free text: every served id-less row is exactly one record
        # (an identical repeat is a counted duplicate), never skipped or merged
        # (this upstream answers an extra id-less row on every page, so its drain can only
        # end on a repeated page: reporting the drain incomplete is the truthful answer)
        problems = _evidence_problems(payload, up, EVIDENCE_PRODUCT[name])
        assert problems == [], f"{name}: " + "; ".join(problems[:4])
        idless = [r for r in payload["records"] if r["provenance"]["record_id"] is None]
        assert len(idless) == len(set(served)), f"{name}: id-less rows lost: {len(idless)}"
        return
    text = uh.all_strings(payload)
    missing = [n for n in served if n not in text]
    assert missing == [], f"{name}: id-less records silently skipped: {missing[:3]}"


def test_c7_collectors_are_covered():
    assert set(_lz_PROTECT_COLLECTORS()) >= {
        "collect_protect_events",
        "collect_protect_device_changes",
    }


def test_c8_key_routed_writes_are_covered():
    assert "create_carrier_subscriber" in _lz_KEY_ROUTED_WRITE_TOOLS()
    assert len(_lz_KEY_ROUTED_WRITE_TOOLS()) >= 10, _lz_KEY_ROUTED_WRITE_TOOLS()


@lazy_parametrize("name", lambda: _lz_KEY_ROUTED_WRITE_TOOLS())
async def test_c8_multi_key_write_never_defaults_to_the_first_key(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts(), missing_keys=frozenset({"k-alpha"}))
    try:
        await _call(monkeypatch, name, up, keys=_KEYS)
    except ToolError as exc:
        assert up.writes() == [], f"{name}: failed after attempting a write: {exc}"
        msg = str(exc)
        assert "alpha" in msg and "beta" in msg, f"{name}: error lists no labels: {msg}"
        return
    wrote = {w.api_key for w in up.writes()}
    assert wrote == {"k-beta"}, f"{name}: write rode {wrote}, not the owning key"


def __getattr__(name: str):
    return _support.__getattr__(name)
