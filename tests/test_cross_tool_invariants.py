"""Cross-tool invariants, enforced by behaviour across EVERY registered tool.

Each property is parametrized over the live tool registry, so a new tool is covered the
moment it is registered (and a tool the harness cannot drive is a failure, not a skip).
The upstream is a shape-faithful fake (``tests/upstream_harness.py``) seeded from
sanitized real responses recorded from a live console (``tests/fixtures/recorded/``).

Properties:

a. Pass-through: with ``UNIFI_REDACT_SECRETS`` unset, every upstream record a tool
   receives is in its response byte-equal (deep compare). Allowed: documented additive
   ``_``-prefixed keys, the ``{"result": [...]}`` list envelope, and tool-owned wrapper
   objects around the records. Record *selection* (get-one-from-a-list, search/filter)
   must return the selected records verbatim. Derived outputs are an explicit, reasoned
   list (``DERIVED``) and nothing else.
b. No truncation: lists longer than any drain page (``LARGE_LIST_ITEMS``) and >1 MB
   records come back complete.
c. Errors: a 400/403/404/500 upstream body appears verbatim in the tool error (or, for
   fan-out tools that report per-item failures, in the result).
d. Unknown or ambiguous host/site fails fast and lists the valid choices.
e. Write tools are refused at the chokepoint under ``UNIFI_WRITE_POLICY=deny`` (no write
   verb reaches the transport) and reach a write verb with default flags.
f. Description hand-offs name real tools; examples validate against the input schema;
   descriptions carry no markup.
g. Additive ``_`` keys a read adds are never sent back on a get -> update round trip.
h. Multi-page upstream lists (cursor, offset/limit/totalCount, page/links.next; >= 3
   pages) are drained by default: every paged query is read to its FINAL page, in every
   paging family (the harness logs each page it serves); a short page never stops a drain below
   ``totalCount``; an upstream that ignores offset never yields duplicates presented as
   complete; only the opt-in ``UNIFI_PAGINATE_MAX_PAGES`` cap may stop early, and then
   the result says ``incomplete: true`` and keeps what it gathered.
i. Multi-key aggregation tools include every key's data and report per-key failures;
   every key failing is an error, and an unknown ``key_label`` lists the valid labels.
j. Every tool completes when it fans out wider than ``UNIFI_MAX_CONCURRENCY``.
k. An unexpected upstream shape raises (or is passed through verbatim) - never an empty
   result.
l. Every host-scoped tool routes to the API key that owns the console (multi-key).
m. Every paging style has a repeated-page guard: an upstream that keeps answering "more"
   with the same page ends in an error or ``incomplete: true``, never a loop, and the
   repeated page is never appended (no added duplicates, incomplete or not).
n. With ``UNIFI_AUDIT_LOG`` set every write attempt (success or failure) is audited, and
   a transport error is reported with its method and path.
o. ``totalCount`` is never invented: every ``totalCount`` a tool returns is a value the
   upstream reported, or null. An upstream that sends no total, and a drain stopped by
   the opt-in cap, never yield a count computed from the records gathered.
p. Search matches the field names real records use (recorded Network Integration
   ``macAddress`` / ``ipAddress``), and a null field never matches.
h2. With ``UNIFI_CACHE_TTL_SECONDS=0`` exactly as with 900: a console/site NAME given to
   any tool is refused against a capped enumeration list (the incomplete state travels
   with the fetched list), and every tool completes on complete lists (a list is never
   re-read from an expired cache entry).
q. A site whose list stopped at the opt-in cap is incomplete, never failed and never
   succeeded, in every fan-out tool that counts sites.
r. Multi-key: one key's unexpected list shape is that key's error; the other keys' data
   is still returned.
z. A normal multi-page drain never returns a record twice, including when one console is
   visible to two API keys (each console site is read once).
s. Structured output is valid for list-valued upstream bodies (Classic ``{meta, data: [...]}``
   reads and writes, v2 bare arrays): a tool advertising an object result never returns a
   list, and a Classic write answered with list-valued data reaches a real FastMCP client.
t. No Classic REST tool or stat read drops the upstream ``meta`` (envelope pass-through).
u. An unknown selector (id / MAC / network id) fails listing every valid choice.
v. Every write tool of an area with a write opt-out (Protect, Mobility, Carrier Fabric,
   connector relay; derived from readOnlyHint and the family index) is refused before
   any upstream call when the opt-out is set; read-only families have no write tools.
w. Every write whose upstream answers 204/empty, a non-JSON body or a bare JSON value
   that is not an object (true, 7, []) completes and returns that body verbatim (as the
   result, or under ``response``). Classic data shapes use an affirmative meta.rc="ok"
   envelope; a malformed or non-affirmative Classic envelope is refused. Every
   read given the same bodies passes them through or raises an actionable error, never
   a FastMCP result-type or Python attribute/type error. Every JSON GET answering its
   record list as bare scalars or with null entries (the /v1/hosts, /v1/sites and console
   site lists included) is passed through, skipped or an actionable shape error: never a
   bare Python exception, raised or inside a result.
x. A bare JSON value where an object or list is expected raises, or is passed through
   verbatim; it is never wrapped in an invented key such as ``{"data": ...}``.
y. A cursor protocol that cycles (A, B, A, ...) or says "more" without a cursor ends in
   an error or ``incomplete: true``; never a loop or a result presented as complete.
ba. ``UNIFI_WRITE_POLICY=deny`` refuses every write tool before ANY upstream call, including the
   resolution and read-before steps of tools that read first.
bb. A free-form body dict reaches the write verbatim: a body key named like a helper
   parameter (``site``, ``host``, ``client``, ``registry``, the id argument) is sent.
bc. No write drops a field its published request schema accepts (the Integration
   sanitizer's reserved fields included: ACL rule ``index``).
bd. Every query parameter of a published write operation is reachable: a required one
   fails fast naming it, an optional one is a tool argument sent only when given. The
   same holds for the optional query parameters of the published READ operations a tool
   passes through (tools whose documented contract is a derived view or a record
   selection excepted). Paging is consistent across list tools: every ``list_*`` tool
   whose upstream operation publishes ``offset`` / ``limit`` exposes both (drain-all by
   default; given, exactly that one page is fetched).
be. A string argument interpolated into a request path never rewrites the request path or
   query: ``?``/``#``/``/`` in it is rejected before any upstream call, or (a spec
   ``type: string`` path id, ``client.path_segment``) is percent-encoded and sent as
   exactly ONE path segment.
bf. A body field the published schema marks required is a required tool argument (no
   default filled in for the caller).
bg. An explicit empty list argument is forwarded as given, never replaced by a default.
bh. "Get it from <tool> (<field>)" hand-offs name the field, and an ``x[].`` path names a
   key the source tool's result really has.
bi. Every tool that drains an offset list returns the upstream ``totalCount``.
bj. A literal body quoted in a description uses a value the published schema accepts,
   unless the same sentence says the controller rejects it.
bk. Filter examples quote string operands; the server instructions attribute RADIUS
   profiles to the Network Integration API.
aa. Opt-in ``dry-run policy`` reaches every write tool: no write verb is sent upstream
   (the connector relay included, also to a Classic ``cmd/stat`` command), and no tool
   description claims there is no dry-run. No dry-run result claims a completed write
   (``deleted: true``, ``forgotten``, a status other than ``dry_run``, an HTTP status
   included); every delete tool, and the connector relay for every method, says
   ``status: "dry_run"``; every preview carries ``params``, equal to the query the same
   call sends without dry-run.
ab. The read-POST classification is anchored: every POST a tool sends that the write
   classifier calls a read is a Classic site ``stat`` route or the ISP-metrics query; a
   Classic command (``cmd/stat`` ...) is always a write.
ac. A tool taking ``sites[]`` entries on consoles owned by different keys queries each
   owning key and merges every key's recorded real response (records tagged
   ``_keyLabel``, the rest of each key's body kept under ``byKey``).
ad. A multi-key merge keeps the single-key access path: every non-framing top-level key
   a tool returns with one key is present when it merges two keys.
ae. An empty (200, no body) or non-JSON body on a tool's own GET is raised naming the
   request (or passed through verbatim); it never surfaces as an attribute/type error.
af. A description that promises ``_keyLabel`` on merged records is kept: the tool's
   two-key result carries ``_keyLabel``.
ag. The connector relay reaches every Classic route namespace (``set/setting``, ``upd``,
   ``list``, ``group``, ``api/self``, ``api/stat/sites``) and forwards ``params`` on the
   write and on its read-before / read-after.
bm. A write body field holding exactly the redaction mask (a ``UNIFI_REDACT_SECRETS``
   read fed back into a write) never reaches upstream, at any nesting depth, in every
   write tool; its siblings still do, the write is not refused, and the result lists the
   dropped paths under ``_redactedFieldsNotSent``.
bl. A write that resolves its target in a list first (v2 device tags; Classic networkconf
   VPN servers, site-to-site tunnels and WANs, scoped by ``purpose``) sends no write verb
   when the target is unknown, and an id of another networkconf purpose is unknown to it;
   the error lists every record of that purpose.
bn. The connector relay honours every per-area write opt-out (Protect, Mobility, Carrier
   Fabric): a relayed mutation on a route class of an opted-out area is refused naming the
   variable before any upstream call, other areas' routes are unaffected, and a relayed
   mutation is sent once on HTTP 429 (never auto-retried).
bo. Pass-through of result keys: every top-level key of a tool result is a key an
   upstream body the tool read carries (at its top level, or of the records it carries),
   an additive ``_``-prefixed key, or a documented result-envelope key from the fixed set
   ``RESULT_ENVELOPE_KEYS``. A tool never invents a non-underscore key (``wans``,
   ``count``, ``cameras`` ...) around an upstream body. Documented derived outputs
   (``DERIVED``) are tool-owned documents and are exempt. The same holds when the upstream
   records are sparse (no recorded fields): a key the record lacks is never invented as
   ``null``.
bp. An empty-body success (204, or 200 with no body) is never an empty MCP result: every
   tool returns an explicit ``null`` text block plus ``structuredContent`` (``{"result":
   null}``) where its output schema admits it, also through a real FastMCP client.
bq. MAC as id: every tool whose ``device_id`` / ``client_id`` accepts "UUID or MAC" sends
   the same requests (and returns the same result) for the MAC in colon, dash and bare
   form as for the id. A MAC the tool resolves to an id that is not found fails listing
   the valid choices before any write; a write addressed upstream by the MAC itself
   (Classic ``stamgr``) sends an unlisted MAC as is, exactly once. Within a tool family,
   every tool taking that argument accepts the MAC.
bq2. No connected-only precondition on a MAC-addressed write: no write tool given a MAC
   (an offline client's, absent from every list) reads a connected-only list (Integration
   ``/sites/{id}/clients``, Classic ``/stat/sta``); every Classic ``stamgr`` tool sends
   that MAC with exactly one write and no non-resolution read. Only writes addressed
   upstream by the Integration client id are exempt (``_ID_ADDRESSED_CLIENT_WRITES``).
br. Id case: every write tool given a hex id in non-canonical case (upper-case) that names
   an upstream record sends, for an id it matches locally (a list resolved before the
   write: an unknown id is refused with no write), exactly the requests it sends for the
   upstream spelling -- the URL and every body field (a body ``_id`` / ``id`` naming the
   record included) carry the upstream form, never the caller's. An id it forwards
   unmatched (the upstream decides) is sent exactly as the caller spelled it. Holds with
   default flags, under ``dry-run policy`` (the preview) and with several sites per console."""

from __future__ import annotations

from tests import _cross_tool_invariants_support as _support
from tests._cross_tool_invariants_support import (  # noqa: F401
    _AA_DELETE_SHAPES,
    _AFFIRMATIVE_CLASSIC_WRITERS,
    _ANY_HANDOFF,
    _AREA_C_FAMILIES,
    _AREA_C_READ_FAMILIES,
    _AREA_PREFIX,
    _AREA_WRITE_OPT_OUTS,
    _ARRAY_UNION,
    _BAD_RADIUS_DELETES,
    _BG_PROBE,
    _BL_CLASSIC,
    _BODYLESS_NO_OP,
    _BP_WIRE_TOOLS,
    _BR_HEX,
    _BR_KNOWN_RESOLVED,
    _BR_MAC,
    _BR_STATES,
    _COLLIDING,
    _CONNECTED_ONLY,
    _DELETE_VERBS,
    _DERIVED_WRITE_CONTROL,
    _DRAINED_PAGING,
    _EA_SITE_ID,
    _ERROR_STATUSES,
    _EVIDENCE_NATIVE_FIELDS,
    _FILTER_EXAMPLE,
    _GET_IT_FROM,
    _HANDOFF,
    _ID_ADDRESSED_CLIENT_WRITES,
    _ID_PROBE,
    _INTERNAL_FAILURES,
    _KEY_IDS,
    _KEYLABEL_PROMISE,
    _KEYS,
    _LIST_DATA_WRITES,
    _LIST_TWIN_UPDATES,
    _LITERAL,
    _MAC_FORMS,
    _MAC_ID_PARAMS,
    _MAC_ONLY,
    _MAC_PARAM_NAMES,
    _MARKUP,
    _MULTI_KEY_SEEN,
    _NO_DRY_RUN_CLAIM,
    _NO_OP_STATUSES,
    _NON_JSON_ERROR_BODIES,
    _NOT_FREE_FORM_BODY,
    _NOT_PASS_THROUGH_BODY,
    _NOT_TOOLS,
    _OFFLINE_MAC,
    _OWN_RESOLUTION_LIST,
    _PAGING_EXEMPT,
    _PAGING_PARAMS,
    _PINNED_PATH_ENUMS,
    _POISON_LABELS,
    _PROBE_QS,
    _PYTHON_ERROR_SIGNATURES,
    _QUERY_ARG_ALIASES,
    _REC_CLIENTS,
    _REC_DEVICES,
    _RELAY_AREA_CASES,
    _RELAY_CLASS_PATHS,
    _RELAY_MUTATION_TOOLS,
    _RENAMED,
    _RESOLVED_ALIASES,
    _RESOLVING_WRITES,
    _RESULT_FRAMING,
    _ROOT,
    _ROUND_TRIP_SCENARIOS,
    _SCALAR_TWIN_UPDATES,
    _SCALAR_TWIN_VALUE,
    _SCALAR_TWIN_WRITES,
    _SELECTORS,
    _SENT_OPTIONALS,
    _SENTINEL,
    _SHAPE_EXEMPT,
    _STAMGR_TOOLS,
    _STATUS_RE,
    _TOOLISH,
    _UNAMBIGUOUS,
    _UNKNOWN,
    _VPN_ID,
    _WAN_ID,
    _WRITE_SAFETY_PROPERTIES,
    AFFIRMATIVE_CLASSIC_WRITERS,
    AFFIRMATIVE_CLASSIC_WRITES,
    AUXILIARY,
    BINARY_TOOLS,
    DERIVED,
    ENUMERATING,
    EVIDENCE_PRODUCT,
    EXACT_ID_ON_CAPPED_LIST,
    FAMILY,
    IDENTITY_FIELDS,
    LARGE_LIST_ITEMS,
    MASKED_FIELDS_KEY,
    MULTI_SOURCE_COMPOSITE,
    NO_UPSTREAM,
    PAGING_FAMILIES,
    PRIMARY_RESOLUTION,
    RAW_RELAY,
    READ_QUERY_ENUMS,
    REDACTION_MASK,
    RESULT_ENVELOPE_KEYS,
    SELECT,
    SELECT_BY_ID,
    SINGLE_DOCUMENT_READS,
    SITE_COUNTING_TOOLS,
    UNWRAP_DEVICES,
    W_BODIES,
    Any,
    APIKeyConfig,
    LazyCatalog,
    Path,
    ToolError,
    _aa_extra_contracts,
    _aa_fill,
    _accepts_mac_as_id,
    _advertises_object,
    _all_description_text,
    _all_descriptions,
    _all_keys,
    _assert_by_key_is_answering,
    _assert_derived_write_contract,
    _audit_lines,
    _audits_path,
    _beta_owns_target,
    _binary_problems,
    _bl_addressed_ids,
    _bl_contract,
    _bl_listed,
    _bl_records,
    _body_returned,
    _br_diffs,
    _br_id_args,
    _br_locally_matched,
    _br_requests,
    _br_run,
    _br_unknown,
    _br_with_body_id,
    _bump,
    _call,
    _call_capped,
    _captured,
    _carrier_fabric,
    _carries,
    _changed_args,
    _ClassicFailureUpstream,
    _completed_write_claims,
    _connected_only_reads,
    _connector,
    _contains_value,
    _decoded_leaves,
    _derive_multi_key_tools,
    _derived_problems,
    _derived_write_tools,
    _drained_paths,
    _drained_totals,
    _dry_run_previews,
    _eligible_a_single_object_envelope_is_returned_whole,
    _eligible_a_upstream_fields_pass_through,
    _eligible_ab_every_read_post_is_a_known_read_route,
    _eligible_ae_empty_or_text_body_raises_naming_the_request,
    _eligible_b_large_bodies_return_complete,
    _eligible_bb_body_keys_named_like_parameters_are_sent,
    _eligible_bc_write_forwards_every_field_its_spec_schema_accepts,
    _eligible_be_path_arguments_reject_query_and_path_characters,
    _eligible_bi_offset_drains_return_the_upstream_total,
    _eligible_c6_upstream_total_survives_a_drain,
    _eligible_c_non_json_error_bodies_reach_the_caller_verbatim,
    _eligible_c_upstream_error_body_verbatim,
    _eligible_capped_lookup,
    _eligible_h2_no_cache_mode_completes,
    _eligible_h_enumeration_cap_is_explicit,
    _eligible_h_ignored_offset_never_silently_duplicates,
    _eligible_h_multi_page_lists_fully_drained,
    _eligible_h_page_cap_is_explicit,
    _eligible_h_short_pages_drain_to_total_count,
    _eligible_i_by_key_kept_for_envelope_less_keys,
    _eligible_i_capped_key_keeps_items_and_says_incomplete,
    _eligible_j_fan_out_completes_beyond_concurrency,
    _eligible_k_unexpected_shape_is_never_an_empty_result,
    _eligible_m_repeated_page_guard,
    _eligible_n_transport_error_names_method_and_path,
    _eligible_o_total_count_never_invented,
    _eligible_r_one_keys_bad_shape_is_that_keys_error,
    _eligible_s_structured_output_valid_for_list_valued_upstream_bodies,
    _eligible_t_no_classic_tool_drops_meta,
    _eligible_x_non_object_body_is_never_wrapped,
    _eligible_y_cursor_cycle_and_missing_cursor_never_complete,
    _eligible_z_multi_page_drain_returns_each_record_once,
    _empty_body_upstream,
    _enum_values,
    _epoch_warnings,
    _evidence_problems,
    _evidence_shape_problems,
    _evidence_write_body_problems,
    _expected_records,
    _FailedReadAfter,
    _fidelity_violations,
    _handoffs,
    _harness_site_id,
    _identity,
    _IdlessRecordUpstream,
    _ie,
    _innerspace_large_body_problems,
    _input_models,
    _internal_failure,
    _invented_keys,
    _invented_wraps,
    _is_aggregation,
    _is_delete_preview,
    _is_delete_tool,
    _is_multi_key,
    _is_owner_lookup,
    _is_read,
    _key_contributed,
    _key_error_text,
    _keys,
    _keys_used,
    _large_innerspace_project,
    _lz__NAME_RESOLVING,
    _lz_AGGREGATION_TOOLS,
    _lz_AREA_C_READ_TOOLS,
    _lz_AREA_C_WRITE_TOOLS,
    _lz_ARRAY_ARG_TOOLS,
    _lz_BO_TOOLS,
    _lz_BQ2_TOOLS,
    _lz_BR_TOOLS,
    _lz_DELETE_TOOLS,
    _lz_DELETION_TOOLS,
    _lz_FREE_FORM_WRITE_TOOLS,
    _lz_HANDOFFS,
    _lz_HOST_TOOLS,
    _lz_KEY_LABEL_TOOLS,
    _lz_KEY_ROUTED_WRITE_TOOLS,
    _lz_KEYLABEL_PROMISE_TOOLS,
    _lz_MAC_AS_ID,
    _lz_MULTI_KEY_TOOLS,
    _lz_NO_OP_CAPABLE_TOOLS,
    _lz_OPT_OUT_WRITE_TOOLS,
    _lz_OWNER_LOOKUP_TOOLS,
    _lz_PAGING_TARGETS,
    _lz_PROTECT_COLLECTORS,
    _lz_READ_QUERY_TARGETS,
    _lz_READ_TOOLS,
    _lz_SITE_TOOLS,
    _lz_SITES_LIST_TOOLS,
    _lz_TOOLS,
    _lz_W_READ_TOOLS,
    _lz_W_WRITE_TOOLS,
    _lz_WRITE_QUERY_TARGETS,
    _lz_WRITE_TOOLS,
    _max_multiplicity,
    _MetaProbeUpstream,
    _mobility,
    _multi_key_candidates,
    _nested_objects,
    _network_mobile_wan,
    _NonAffirmativeClassicWriteUpstream,
    _object_param,
    _object_params,
    _offline_mac_args,
    _optional_array_args,
    _page_values,
    _pages,
    _pagination,
    _paging_target_for,
    _paging_target_of,
    _paging_targets,
    _path_string_args,
    _preview_param_sets,
    _probe,
    _probe_counts,
    _probes,
    _ProtocolWriteBodyUpstream,
    _query_arg,
    _query_enums,
    _query_params,
    _quiet_logs,
    _read_post_routes,
    _read_query_targets,
    _read_query_targets_for,
    _read_query_targets_of,
    _ReadAfterFailureUpstream,
    _record_of,
    _reported_totals,
    _request_body_props,
    _result_totals,
    _round_trip,
    _round_trip_pairs,
    _run_coroutine,
    _scalar_twin_pairs,
    _schema_props,
    _schema_types,
    _secret_args,
    _secret_run,
    _sent,
    _sent_leaves,
    _sent_values,
    _served_once,
    _served_pages,
    _sites_schema,
    _snake,
    _spec_operation,
    _specced_body_writes,
    _StatefulWriteUpstream,
    _status,
    _string_leaves,
    _system_log,
    _takes_object_id,
    _tools,
    _top_keys,
    _total_counts,
    _twin_hosts,
    _two_key_hosts,
    _undrained_totals,
    _unknown_for,
    _upstream_keys,
    _usage_workflows,
    _write_bodies,
    _write_query_targets,
    _write_query_targets_for,
    _write_query_targets_of,
    _write_sequence,
    asyncio,
    base64,
    binascii,
    class_axis,
    families,
    family_is_integration,
    functools,
    httpx,
    is_credential_field,
    is_dry_run_preview,
    json,
    jsonschema,
    lazy_parametrize,
    logging,
    mask_path,
    pytest,
    quote,
    re,
    read_only,
    refusals,
    route_secrets,
    sc,
    scrub,
    server,
    tool_args,
    tool_batches,
    tools_by_name,
    uh,
)


@tool_batches(
    "name", lambda: sorted(_lz_TOOLS()), eligible=_eligible_a_upstream_fields_pass_through
)
async def test_a_upstream_fields_pass_through(monkeypatch, name):
    if name in NO_UPSTREAM or name in DERIVED:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream()
    res = await _call(monkeypatch, name, up)
    payload = uh.result_payload(res)
    problems = _fidelity_violations(name, payload, up) + _binary_problems(name, payload, up)
    assert problems == [], f"{name}: " + "; ".join(problems[:5])


@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), eligible=_eligible_a_single_object_envelope_is_returned_whole
)
async def test_a_single_object_envelope_is_returned_whole(monkeypatch, name):
    """A read answered by ONE single-object envelope (``{data: {...}, httpStatusCode,
    traceId}``) returns that envelope verbatim, never just ``data`` and never re-wrapped
    under a tool-owned key (``{device: ...}``): the envelope fields are upstream data."""
    if name in NO_UPSTREAM or name in DERIVED or name in SELECT:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream()
    payload = uh.result_payload(await _call(monkeypatch, name, up))
    primary = [
        s
        for s in up.served
        if 200 <= s.status < 300 and not s.resolution and isinstance(s.body, dict)
    ]
    if len(primary) != 1 or not isinstance(primary[0].body.get("data"), dict):
        raise AssertionError("inapplicable case was not filtered before batching")
    body = primary[0].body
    assert isinstance(payload, dict), f"{name}: returned {type(payload).__name__}"
    lost = {k: v for k, v in body.items() if uh.strip_additive(payload.get(k), v) != v}
    assert not lost, f"{name}: envelope fields not returned verbatim: {sorted(lost)}"


async def test_a_binary_tools_are_exercised(monkeypatch):
    """The byte-exact binary check is not vacuous: each binary tool is served bytes."""
    assert set(BINARY_TOOLS) <= set(_lz_TOOLS())
    for name in BINARY_TOOLS:
        up = uh.FakeUpstream()
        payload = uh.result_payload(await _call(monkeypatch, name, up))
        served = [s.body for s in up.served if isinstance(s.body, bytes)]
        assert served, f"{name}: no binary body served"
        assert _binary_problems(name, payload, up) == [], name
        # a single altered byte is caught
        tampered = {"image_base64": base64.b64encode(served[0][:-1] + b"\x00").decode()}
        assert _binary_problems(name, tampered, up) != [], name


def test_a_policy_lists_name_real_tools_only():
    listed = (
        set(NO_UPSTREAM)
        | set(DERIVED)
        | set(SELECT)
        | RAW_RELAY
        | set(AUXILIARY)
        | set(PRIMARY_RESOLUTION)
        | UNWRAP_DEVICES
        | set(ENUMERATING)
    )
    assert listed - set(_lz_TOOLS()) == set()
    # every exception carries its own specific reason (no generic keyword match)
    for policy in (NO_UPSTREAM, DERIVED, SELECT, ENUMERATING):
        for name, reason in policy.items():
            assert isinstance(reason, str) and len(reason.split()) >= 4, name
    assert len(set(DERIVED.values())) == len(DERIVED)
    assert len(set(SELECT.values())) == len(SELECT)


def test_write_safety_properties_never_consult_the_derived_table():
    """No eligibility function or test body of a write-safety property references DERIVED."""
    import inspect
    import sys

    offenders = []
    for name, obj in vars(sys.modules[__name__]).items():
        match = re.match(r"(?:_eligible|test)_([a-z]+\d*)_", name)
        if match and match.group(1) in _WRITE_SAFETY_PROPERTIES and callable(obj):
            target = getattr(obj, "__wrapped__", obj)
            try:
                source = inspect.getsource(target)
            except (OSError, TypeError):
                continue
            if re.search(r"\bDERIVED\b", source):
                offenders.append(name)
    assert offenders == [], f"write-safety properties consult DERIVED: {offenders}"


async def test_every_derived_write_tool_is_exercised_by_the_write_safety_properties(monkeypatch):
    """A derived write keeps the full write contract. No DERIVED tool is a write at this head
    (the Network evidence collector is a read), so the contract also runs on a real write
    control and the loop can never be empty."""
    derived_writes = _derived_write_tools()
    assert "collect_network_incident_evidence" not in derived_writes, derived_writes
    assert _DERIVED_WRITE_CONTROL in _lz_W_WRITE_TOOLS()
    assert _DERIVED_WRITE_CONTROL not in DERIVED
    exercised = [*derived_writes, _DERIVED_WRITE_CONTROL]
    assert exercised, "the derived-write contract exercised no tool"
    for name in exercised:
        await _assert_derived_write_contract(monkeypatch, name)


async def test_derived_write_contract_catches_a_derived_write_without_a_count_check(monkeypatch):
    """Negative control: a write added to DERIVED is selected, and the contract fails it until
    the count check knows it."""
    monkeypatch.setitem(DERIVED, _DERIVED_WRITE_CONTROL, "synthetic derived write")
    assert _derived_write_tools() == [_DERIVED_WRITE_CONTROL]
    with pytest.raises(AssertionError, match="derived tool without a count check"):
        await _assert_derived_write_contract(monkeypatch, _DERIVED_WRITE_CONTROL)


def test_every_derived_tool_has_a_count_check():
    assert all(
        _derived_problems(n, {}, uh.FakeUpstream()) != ["derived tool without a count check"]
        for n in DERIVED
    )


@pytest.mark.xdist_group(name="large-bodies")
@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), max_batch=6, eligible=_eligible_b_large_bodies_return_complete
)
async def test_b_large_bodies_return_complete(monkeypatch, name, large_body_cache):
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    prim = PRIMARY_RESOLUTION.get(name)
    up = uh.FakeUpstream(mode="big", big_items=LARGE_LIST_ITEMS, big_resolution=prim is not None)
    if name in {
        "get_innerspace_project",
        "get_innerspace_summary",
        "get_unifi_placement_snapshot",
        "list_innerspace_devices",
    }:
        up.project_body = _large_innerspace_project()
    res = await _call(monkeypatch, name, up)
    payload = uh.result_payload(res)
    innerspace_problems = _innerspace_large_body_problems(name, payload, up)
    assert innerspace_problems == [], f"{name}: " + "; ".join(innerspace_problems)
    # binary assets: the complete bytes, decoded exactly, no size cap
    assert _binary_problems(name, payload, up) == [], name
    if name in DERIVED:
        problems = _derived_problems(name, payload, up)
        assert problems == [], f"{name}: " + "; ".join(problems[:4])
        return
    if name in SELECT:
        assert _fidelity_violations(name, payload, up) == []
        return
    big_lists = 0
    for s in up.served:
        if not 200 <= s.status < 300 or isinstance(s.body, bytes | str):
            continue
        if s.resolution and not (prim and s.path.endswith(prim)):
            continue
        if any(a in s.path for a in AUXILIARY.get(name, ())):
            continue
        recs = uh.upstream_records(s.body)
        if len(recs) >= LARGE_LIST_ITEMS:
            if prim and s.resolution:
                wire_bytes = len(json.dumps(s.body, separators=(",", ":")).encode())
                assert wire_bytes <= 16 * 1024 * 1024, (
                    f"{name}: synthetic primary body is {wire_bytes} bytes"
                )
            big_lists += 1
            got = _probes(payload)
            missing = [
                r["probe"]
                for r in recs
                if isinstance(r, dict) and isinstance(r.get("probe"), str) and r["probe"] not in got
            ]
            assert missing == [], f"{name}: {len(missing)} of {len(recs)} items dropped"
        for r in recs:
            if isinstance(r, dict) and "blob" in r:
                assert uh.contains_text(payload, r["blob"]), f"{name}: >1 MB field truncated"
    if prim:
        # the enumeration tools are really served a LARGE_LIST_ITEMS list with a > 1 MB entry
        hit = [
            s
            for s in up.served
            if s.resolution
            and s.path.endswith(prim)
            and len(uh.upstream_records(s.body)) >= LARGE_LIST_ITEMS
            and any(isinstance(r, dict) and "blob" in r for r in uh.upstream_records(s.body))
        ]
        assert hit and big_lists, f"{name}: big enumeration scenario not exercised"


@class_axis(
    "name",
    lambda: sorted(_lz_TOOLS()),
    status=lambda: _ERROR_STATUSES,
    eligible=_eligible_c_upstream_error_body_verbatim,
)
async def test_c_upstream_error_body_verbatim(monkeypatch, name, status):
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    body = json.dumps(
        {
            "statusCode": status,
            "code": "api.probe-error",
            "message": f"probe reason {name}",
            "requestPath": "/probe/path",
            "detail": {"field": "x", "why": "upstream said so"},
        },
        separators=(",", ":"),
    )
    up = uh.FakeUpstream(
        mode="error",
        error_status=status,
        error_body=body,
        error_resolution=name in PRIMARY_RESOLUTION,
    )
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError as exc:
        assert body in str(exc), f"{name}: upstream {status} body not verbatim in: {exc}"
        return
    # Fan-out / per-item tools report the failure in the result instead of raising.
    payload = uh.result_payload(res)
    text = uh.all_strings(payload)
    leaves = _string_leaves(payload)
    parsed = json.loads(body)
    assert any(body in leaf for leaf in leaves) or uh.contains_record(payload, parsed), (
        f"{name}: upstream {status} was swallowed (no error, body absent): {text[:300]}"
    )


@class_axis(
    "name",
    lambda: sorted(_lz_TOOLS()),
    body_kind=lambda: sorted(_NON_JSON_ERROR_BODIES),
    eligible=_eligible_c_non_json_error_bodies_reach_the_caller_verbatim,
)
async def test_c_non_json_error_bodies_reach_the_caller_verbatim(monkeypatch, name, body_kind):
    """Text, empty, and >1 MiB non-2xx bodies keep their original bytes for every tool.

    The JSON-only companion above cannot detect a client path that parses, masks, or
    truncates arbitrary error content before the MCP caller receives it.
    """
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    body = _NON_JSON_ERROR_BODIES[body_kind]
    up = uh.FakeUpstream(
        mode="error",
        error_status=500,
        error_body=body,
        error_resolution=name in PRIMARY_RESOLUTION,
    )
    try:
        result = await _call(monkeypatch, name, up)
    except ToolError as exc:
        caller_text = str(exc)
    else:
        caller_text = uh.all_strings(uh.result_payload(result))
    assert up.served, f"{name}: no upstream request was made"
    assert any(s.status == 500 and s.body == body for s in up.served), name
    assert body in caller_text, f"{name}: {body_kind} error body was rewritten or masked"


@tool_batches("name", lambda: _lz_HOST_TOOLS())
async def test_d_unknown_host_lists_valid_choices(monkeypatch, name):
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), "host": "no-such-console"}
    up = uh.FakeUpstream()
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, args)
    assert "no-such-console" in str(exc.value), name
    assert uh.HOST in str(exc.value), f"{name}: valid console not listed: {exc.value}"
    assert up.writes() == [], name


@tool_batches("name", lambda: _lz_SITE_TOOLS())
async def test_d_unknown_site_lists_valid_choices(monkeypatch, name):
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), "site": "no-such-site"}
    if "host" in (_lz_TOOLS()[name].parameters.get("properties") or {}):
        args.setdefault("host", uh.HOST)
    up = uh.FakeUpstream()
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, args)
    msg = str(exc.value)
    assert "no-such-site" in msg, name
    assert "Default" in msg or "default" in msg, f"{name}: valid sites not listed: {msg}"
    assert up.writes() == [], name


@tool_batches("name", lambda: _lz_HOST_TOOLS())
async def test_d_ambiguous_host_fails_fast_listing_matches(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key={"k-test": _twin_hosts()})
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), "host": uh.HOST}
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, args)
    msg = str(exc.value)
    assert uh.HOST_ID in msg and "FA0099:0000000099" in msg, f"{name}: {msg}"
    assert up.writes() == []


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_e_write_refused_at_chokepoint_when_read_only(monkeypatch, name):
    up = uh.FakeUpstream()
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, env={read_only.ENV_VAR: "deny"})
    assert read_only.ENV_VAR in str(exc.value), f"{name}: {exc.value}"
    assert up.writes() == [], f"{name}: write reached the transport under read-only"


@tool_batches("name", lambda: _lz_WRITE_TOOLS())
async def test_e_write_reaches_a_write_verb_by_default(monkeypatch, name):
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up)
    assert up.writes(), f"{name}: no write verb reached the transport (route not proven)"


def test_f_every_tool_reference_is_registered():
    phantom = []
    for where, text in _all_descriptions():
        for m in _TOOLISH.finditer(text):
            ref = m.group(1).rstrip("_")
            if ref in _lz_TOOLS() or ref in _NOT_TOOLS or ref.endswith("_id"):
                continue
            if any(t.startswith(ref + "_") or t == ref for t in _lz_TOOLS()):
                continue
            if (
                f"`{ref}`" in text
                or re.search(rf"\b{ref}\s*\(", text)
                or re.search(rf"(use|call|from|see|via|with|to)\s+`?{ref}\b", text, re.I)
            ):
                phantom.append(f"{where}: {ref}")
    assert phantom == [], f"descriptions reference unregistered tools: {phantom}"


def test_f_get_it_from_handoffs_name_real_tools():
    bad = [
        f"{where}: {m.group(1)}"
        for where, text in _all_descriptions()
        for m in _GET_IT_FROM.finditer(text)
        if m.group(1) not in _lz_TOOLS()
    ]
    assert bad == []


def test_f_examples_validate_against_the_input_schema():
    from unifi_fabric.argument_errors import _example_from_description

    bad = []
    seen = 0
    for name, tool in _lz_TOOLS().items():
        example = _example_from_description(tool.description or "")
        if example is None:
            continue
        seen += 1
        schema = dict(tool.parameters)
        schema["additionalProperties"] = False
        try:
            jsonschema.validate(json.loads(example), schema)
        except jsonschema.ValidationError as exc:
            bad.append(f"{name}: {exc.message}")
    assert seen >= 50
    assert bad == []


def test_f_coverage_md_confirm_count_matches_the_registry():
    """The count in docs/COVERAGE.md of tools that accept the ignored ``confirm`` parameter is the
    number of registered tools whose input schema has it (it said 11 while 43 did)."""
    doc = (_ROOT / "docs" / "COVERAGE.md").read_text()
    stated = re.findall(r"(\d+) write and action tools[^\n]*?accept an optional `confirm`", doc)
    actual = sum("confirm" in (t.parameters.get("properties") or {}) for t in _lz_TOOLS().values())
    assert stated, "docs/COVERAGE.md no longer states how many tools accept confirm"
    assert {int(n) for n in stated} == {actual}, (
        f"docs/COVERAGE.md says {stated}, registry has {actual}"
    )


def test_f_no_markdown_link_or_html_markup_in_tool_descriptions():
    bad = [where for where, text in _all_descriptions()[1:] if _MARKUP.search(text)]
    assert bad == []


def test_g_scalar_twin_updates_take_no_object():
    """An exempt twin really takes no object parameter (an exemption cannot go stale)."""
    assert "update_protect_device_password" in _SCALAR_TWIN_UPDATES
    for name in _SCALAR_TWIN_UPDATES:
        assert _object_param(_lz_TOOLS()[name]) is None, name


def test_g_list_twin_updates_take_no_object():
    """A list-change twin really takes no object parameter (the exemption cannot go stale)."""
    for name in _LIST_TWIN_UPDATES:
        assert _object_param(_lz_TOOLS()[name]) is None, name


@lazy_parametrize("scenario", lambda: sorted(_ROUND_TRIP_SCENARIOS))
@lazy_parametrize("read_tool,write_tool", lambda: _round_trip_pairs())
async def test_g_additive_keys_never_written_back(monkeypatch, read_tool, write_tool, scenario):
    rt = await _round_trip(monkeypatch, read_tool, write_tool, scenario)
    assert rt["param"] is not None, f"{write_tool}: no object parameter takes the read result"
    assert rt["writes"], f"{write_tool}: no write reached the transport"
    assert rt["reached"], f"{read_tool}->{write_tool}: the edited record never reached the write"
    assert rt["leaked"] == [], f"{read_tool}->{write_tool} sent additive keys back: {rt['leaked']}"


def test_g_every_scalar_twin_has_a_write_contract():
    assert set(_SCALAR_TWIN_WRITES) == set(_SCALAR_TWIN_UPDATES)
    for read_tool, write_tool in _scalar_twin_pairs():
        assert read_tool in _lz_TOOLS() and write_tool in _lz_TOOLS(), (read_tool, write_tool)


@lazy_parametrize("scenario", lambda: sorted(_ROUND_TRIP_SCENARIOS))
@lazy_parametrize("read_tool,write_tool", lambda: _scalar_twin_pairs())
async def test_g_scalar_twin_sends_only_its_scalar(monkeypatch, read_tool, write_tool, scenario):
    """get -> update of a scalar twin: the update sends exactly its one scalar field, so
    nothing the read added (or any other read field) is written back."""
    read_up = uh.FakeUpstream(**_ROUND_TRIP_SCENARIOS[scenario])
    payload = uh.result_payload(await _call(monkeypatch, read_tool, read_up))
    assert [s for s in read_up.served if not s.resolution], f"{read_tool}: no read was sent"
    assert payload is not None, f"{read_tool}: empty read result"
    param, key, method, suffix = _SCALAR_TWIN_WRITES[write_tool]
    args = tool_args.generated_args(_lz_TOOLS()[write_tool])
    args[param] = _SCALAR_TWIN_VALUE
    write_up = uh.FakeUpstream()
    await _call(monkeypatch, write_tool, write_up, args)
    writes = write_up.writes()
    assert [(w.method, w.path.endswith(suffix)) for w in writes] == [(method, True)], [
        (w.method, w.path) for w in writes
    ]
    assert writes[0].sent_json == {key: _SCALAR_TWIN_VALUE}, writes[0].sent_json


async def test_g_round_trips_carry_additive_keys(monkeypatch):
    """Property (g) is not vacuous: real reads add ``_`` keys to the very record that is
    fed into the write (so only the write-side strip keeps them from going upstream)."""
    added: dict[tuple[str, str, str], set[str]] = {}
    for read_tool, write_tool in _round_trip_pairs():
        for scenario in _ROUND_TRIP_SCENARIOS:
            rt = await _round_trip(monkeypatch, read_tool, write_tool, scenario)
            if rt["added_to_record"]:
                added[(read_tool, write_tool, scenario)] = rt["added_to_record"]
    assert added, "no round-trip read added a _ key to the record it hands to the write"
    seen = set().union(*added.values())
    assert {"_resolved_networks", "_resolvedNetworksError", "_wanHealthError"} <= seen, seen


@tool_batches("name", lambda: _lz_READ_TOOLS(), eligible=_eligible_h_multi_page_lists_fully_drained)
async def test_h_multi_page_lists_fully_drained(monkeypatch, name):
    if name in MULTI_SOURCE_COMPOSITE:
        raise AssertionError("inapplicable case was not filtered before batching")
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged")
    payload = uh.result_payload(await _call(monkeypatch, name, up))
    if name in DERIVED:
        problems = _derived_problems(name, payload, up)
    else:
        problems = _fidelity_violations(name, payload, up)
    # every paged query the tool started was read to its FINAL page (every family:
    # Integration offset, Site Manager nextToken, Carrier cursor, Mobility / Protect
    # events offset, Protect recognition page/links.next, the enumeration lists) -
    # not only "the records served came back", which a first-page-only drain passes
    if name not in RAW_RELAY:  # a relay forwards exactly the one request asked for
        problems += up.undrained()
    assert problems == [], f"{name}: " + "; ".join(problems[:4])
    # every mention of "incomplete" is an "incomplete": false flag (one false flag
    # elsewhere in the payload no longer excuses a true one)
    assert "incomplete" not in uh.all_strings(payload).replace('"incomplete": false', ""), (
        f"{name}: incomplete without a cap"
    )


def test_h_single_document_reads_are_read_tools():
    assert set(SINGLE_DOCUMENT_READS) <= set(_lz_READ_TOOLS())


@tool_batches("name", lambda: _lz_READ_TOOLS(), eligible=_eligible_h_page_cap_is_explicit)
async def test_h_page_cap_is_explicit(monkeypatch, name):
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    probe = uh.FakeUpstream(mode="paged")
    await _call(monkeypatch, name, probe)
    if name in SINGLE_DOCUMENT_READS:
        reads = [s.path for s in probe.served if not s.resolution]
        assert not _drained_paths(probe), f"{name}: a single-document read drained pages"
        assert len(reads) == 1, f"{name}: expected one document request, sent {reads}"
        return
    if not _drained_paths(probe):
        raise AssertionError("inapplicable case was not filtered before batching")
    try:
        res, up = await _call_capped(
            monkeypatch,
            name,
            lambda: uh.FakeUpstream(mode="paged"),
            {"UNIFI_PAGINATE_MAX_PAGES": "2"},
        )
    except ToolError as exc:
        pytest.fail(f"{name}: capped drain raised instead of returning partial: {exc}")
    if name in SELECT_BY_ID:
        # the target is on the gathered pages: it comes back verbatim, no failure
        problems = _fidelity_violations(name, uh.result_payload(res), up)
        assert problems == [], f"{name}: " + "; ".join(problems[:3])
        return
    text = uh.all_strings(uh.result_payload(res))
    assert '"incomplete": true' in text, f"{name}: capped drain not flagged incomplete"
    first_page = [s for s in up.served if not s.resolution and 200 <= s.status < 300]
    gathered = [r for s in first_page[:1] for r in uh.upstream_records(s.body)]
    assert gathered, f"{name}: the capped drain gathered no records (property vacuous)"
    got = _probes(uh.result_payload(res))
    for rec in gathered:
        if isinstance(rec, dict) and "probe" in rec and name not in set(SELECT) | set(DERIVED):
            assert rec["probe"] in got, f"{name}: gathered items dropped on cap"


@tool_batches("name", lambda: sorted(SELECT_BY_ID), eligible=_eligible_capped_lookup)
async def test_h_capped_lookup_miss_says_list_incomplete(monkeypatch, name):
    """A by-id selection whose target is NOT on the pages a capped drain gathered fails
    saying the list was incomplete (never a bare "not found" that reads as definitive)."""
    probe = uh.FakeUpstream(mode="paged")
    await _call(monkeypatch, name, probe)
    assert _drained_paths(probe), f"{name}: selected lookup no longer drains a list"
    args = tool_args.generated_args(_lz_TOOLS()[name])
    param = SELECT_BY_ID[name]
    args[param] = {
        uh.ARG_ID: "00000000-0000-4000-8000-00000000ffff",
        uh.ARG_HEX: "ffffffffffffffffffffffff",
        uh.ARG_MAC: "02:00:5e:ff:ff:ff",
    }.get(args[param], "absent-probe-key")
    up = uh.FakeUpstream(mode="paged")
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, args, env={"UNIFI_PAGINATE_MAX_PAGES": "2"})
    msg = str(exc.value).lower()
    assert "incomplete" in msg or "unifi_paginate_max_pages" in msg or "cap" in msg, (
        f"{name}: capped-drain miss reads as definitive: {exc.value}"
    )


def test_h_select_by_id_names_real_selection_tools():
    assert set(SELECT_BY_ID) <= set(SELECT)
    for name, param in SELECT_BY_ID.items():
        assert param in (_lz_TOOLS()[name].parameters.get("properties") or {}), name


@tool_batches("name", lambda: sorted(_lz_TOOLS()), eligible=_eligible_h_enumeration_cap_is_explicit)
async def test_h_enumeration_cap_is_explicit(monkeypatch, name):
    """Only the console / site enumeration lists are paged and capped: no tool - read or
    write - fails when given exact ids (the target is on the pages gathered), a name is
    refused as unresolvable-under-cap before any write, a write tool still
    reaches its write verb, and every enumerating tool flags its result."""
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    try:
        res, up = await _call_capped(
            monkeypatch,
            name,
            lambda: uh.FakeUpstream(page_resolution=True),
            {"UNIFI_PAGINATE_MAX_PAGES": "2"},
        )
    except ToolError as exc:
        pytest.fail(f"{name}: a capped enumeration list made the tool fail: {exc}")
    if name in _lz_WRITE_TOOLS():
        assert up.writes(), f"{name}: no write verb reached under a capped enumeration list"
    if name in EXACT_ID_ON_CAPPED_LIST:
        text = uh.all_strings(uh.result_payload(res))
        assert '"incomplete": true' not in text and '"_incomplete": true' not in text, (
            f"{name}: an exact siteId on a capped list is a complete resolution"
        )
        assert '"_incompleteReason"' not in text and '"incompleteReason"' not in text
        return
    if name not in ENUMERATING:
        return
    text = uh.all_strings(uh.result_payload(res))
    assert '"incomplete": true' in text or '"_incompleteReason"' in text, (
        f"{name}: capped site/console list not flagged incomplete: {text[:200]}"
    )


@class_axis("name", lambda: _lz__NAME_RESOLVING(), ttl=lambda: ["0", "900"])
async def test_h2_name_refused_under_cap_at_every_cache_ttl(monkeypatch, name, ttl):
    """The incomplete state lives with the fetched list, never in a TTL marker: a
    console/site NAME is refused against a capped enumeration list before any write, with
    UNIFI_CACHE_TTL_SECONDS=0 (no cache) exactly as with 900."""
    up = uh.FakeUpstream(page_resolution=True)
    env = {"UNIFI_PAGINATE_MAX_PAGES": "2", "UNIFI_CACHE_TTL_SECONDS": ttl}
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, env=env)
    assert _UNAMBIGUOUS in str(exc.value), f"{name} (ttl {ttl}): {exc.value}"
    assert not up.writes(), f"{name} (ttl {ttl}): write sent before the refusal"


@tool_batches("name", lambda: sorted(_lz_TOOLS()), eligible=_eligible_h2_no_cache_mode_completes)
async def test_h2_no_cache_mode_completes(monkeypatch, name):
    """With UNIFI_CACHE_TTL_SECONDS=0 every tool completes on complete lists: a fetched
    list is used directly, never re-read from a cache entry that has already expired."""
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up, env={"UNIFI_CACHE_TTL_SECONDS": "0"})

    if name in MULTI_SOURCE_COMPOSITE:
        raise AssertionError("inapplicable case was not filtered before batching")


@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), eligible=_eligible_h_short_pages_drain_to_total_count
)
async def test_h_short_pages_drain_to_total_count(monkeypatch, name):
    """An upstream that serves fewer items than requested (clamped page size) while its
    totalCount says more must still be drained to totalCount, or flagged incomplete."""
    if name in NO_UPSTREAM or name in RAW_RELAY:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged", clamp_limit=7)
    payload = uh.result_payload(await _call(monkeypatch, name, up))
    text = uh.all_strings(payload)
    if '"incomplete": true' in text:
        return
    if name in DERIVED:
        # a derived view must be computed from the whole list: every item up to
        # totalCount was read from the upstream, and the rollup matches what was read
        problems = _derived_problems(name, payload, up) + _undrained_totals(up)
    else:
        problems = _fidelity_violations(name, payload, up)
    served_offsets = [s for s in up.served if family_is_integration(s.path) and not s.resolution]
    for s in served_offsets:
        body = s.body if isinstance(s.body, dict) else {}
        total = body.get("totalCount")
        if isinstance(total, int):
            got = _probes(payload)
            want = {f"{s.path}#{i}" for i in range(total)}
            if name not in SELECT and name not in DERIVED and not want <= got:
                problems.append(f"{s.path}: {len(want - got)} of {total} items silently dropped")
            break
    assert problems == [], f"{name}: " + "; ".join(problems[:3])


@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), eligible=_eligible_h_ignored_offset_never_silently_duplicates
)
async def test_h_ignored_offset_never_silently_duplicates(monkeypatch, name):
    """An upstream that ignores offset (always page one) must not loop forever or return
    duplicated pages as if complete: the result is an error or flagged incomplete."""
    if name in NO_UPSTREAM or name in RAW_RELAY:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged", ignore_offset=True)
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError:
        return
    payload = uh.result_payload(res)
    if '"incomplete": true' in uh.all_strings(payload):
        return
    if name in DERIVED:
        # a derived view never counts a repeated page: if the drain read the same page
        # twice it must have said so (error or incomplete), which it did not
        repeated = [
            s.path
            for s in up.served
            if family_is_integration(s.path)
            and not s.resolution
            and "offset=" in s.query
            and not re.search(r"(^|&)offset=0(&|\Z)", s.query)
        ]
        assert repeated == [], f"{name}: derived view built over repeated pages {repeated[:2]}"
        return
    probes: list[str] = []
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if isinstance(node.get("probe"), str) and "/integration/" in node["probe"]:
                probes.append(node["probe"])
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    dupes = len(probes) - len(set(probes))
    assert dupes == 0, f"{name}: {dupes} duplicated items returned as a complete result"


@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), eligible=_eligible_j_fan_out_completes_beyond_concurrency
)
async def test_j_fan_out_completes_beyond_concurrency(monkeypatch, name):
    """Every tool completes when it fans out to more consoles/sites (14) than
    UNIFI_MAX_CONCURRENCY (10): no nested gather/semaphore deadlock."""
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(site_count=14)
    args = tool_args.generated_args(_lz_TOOLS()[name])
    if name == "compare_site_performance":
        args["sites"] = [uh.SITE] + [f"fanout{i}" for i in range(1, 14)]
    await _call(monkeypatch, name, up, args, env={"UNIFI_MAX_CONCURRENCY": "10"})


def test_i_multi_key_coverage_is_derived_and_complete():
    """The derived set covers every org-scoped family that must aggregate across keys."""
    must = {
        n
        for n in _lz_TOOLS()
        if n == "get_isp_metrics" or "sdwan" in n or re.match(r"(list|get)_(mobility|carrier)_", n)
    }
    must |= {"list_hosts", "list_sites", "list_all_devices", "list_devices", "get_fleet_summary"}
    assert must - set(_lz_MULTI_KEY_TOOLS()) == set(), sorted(must - set(_lz_MULTI_KEY_TOOLS()))
    assert set(_lz_AGGREGATION_TOOLS()) & set(_lz_READ_TOOLS()) == set(_lz_AGGREGATION_TOOLS())


@tool_batches("name", _multi_key_candidates, member=_is_aggregation)
async def test_i_every_key_contributes(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts(), tag_keys=True)
    payload = uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
    missing = [k for k in _KEY_IDS if not _key_contributed(name, k, payload, up)]
    assert missing == [], f"{name}: data of {missing} missing from the merged result"


@tool_batches("name", _multi_key_candidates, member=_is_multi_key)
async def test_i_every_key_failing_is_an_error(monkeypatch, name):
    up = uh.FakeUpstream(
        hosts_by_key=_two_key_hosts(), failing_keys=frozenset({"k-alpha", "k-beta"})
    )
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, keys=_KEYS)
    assert "lacks scope" in str(exc.value), f"{name}: {exc.value}"


@tool_batches("name", _multi_key_candidates, member=_is_owner_lookup)
@lazy_parametrize("absent", lambda: ["missing", "failing"])
async def test_i_lookup_finds_the_owning_key(monkeypatch, name, absent):
    """A lookup by id finds the object on whichever key holds it: the first key not
    holding it (404) or lacking scope (403) never fails the call or hides the owner."""
    kw = {"missing_keys" if absent == "missing" else "failing_keys": frozenset({"k-alpha"})}
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts(), tag_keys=True, **kw)
    payload = uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
    if name in _lz_WRITE_TOOLS():
        wrote = {w.api_key for w in up.writes() if 200 <= w.status < 300}
        assert wrote == {"k-beta"}, f"{name}: write rode {wrote}, not the owning key"
    else:
        assert _key_contributed(name, "k-beta", payload, up), f"{name}: owner's object missing"


@lazy_parametrize("name", lambda: _lz_KEY_LABEL_TOOLS())
async def test_i_unknown_key_label_lists_valid_labels(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts())
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), "key_label": "no-such-key"}
    with pytest.raises(ToolError) as exc:
        await _call(monkeypatch, name, up, args, keys=_KEYS)
    msg = str(exc.value)
    assert "no-such-key" in msg and "alpha" in msg and "beta" in msg, f"{name}: {msg}"
    assert up.writes() == [], name


@tool_batches(
    "name",
    _multi_key_candidates,
    member=_is_aggregation,
    eligible=_eligible_i_capped_key_keeps_items_and_says_incomplete,
)
async def test_i_capped_key_keeps_items_and_says_incomplete(monkeypatch, name):
    """Multi-key: a key whose drain stops at the opt-in cap keeps what it gathered and the
    result says incomplete (never an error, never dropped items)."""
    probe = uh.FakeUpstream(mode="paged", hosts_by_key=_two_key_hosts())
    await _call(monkeypatch, name, probe, keys=_KEYS)
    prim = PRIMARY_RESOLUTION.get(name)
    if not _drained_paths(probe) and not prim:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged", hosts_by_key=_two_key_hosts(), tag_keys=True)
    try:
        res = await _call(monkeypatch, name, up, keys=_KEYS, env={"UNIFI_PAGINATE_MAX_PAGES": "2"})
    except ToolError as exc:
        pytest.fail(f"{name}: capped multi-key drain raised: {exc}")
    payload = uh.result_payload(res)
    text = uh.all_strings(payload)
    assert '"incomplete": true' in text, f"{name}: capped multi-key drain not flagged"
    dropped = [k for k in _KEY_IDS if not _key_contributed(name, k, payload, up)]
    assert dropped == [], f"{name}: capped key(s) {dropped} had their items dropped"


@tool_batches("name", _multi_key_candidates, member=_is_aggregation)
async def test_i_failing_key_reported_not_hidden(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts(), failing_keys=frozenset({"k-beta"}))
    try:
        payload = uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
    except ToolError as exc:
        assert "lacks scope" in str(exc), f"{name}: {exc}"
        return
    text = uh.all_strings(payload)
    assert "lacks scope" in text, f"{name}: beta failure not reported: {text[:300]}"
    assert "beta" in text, f"{name}: failing key not named"


@tool_batches("name", _multi_key_candidates, member=_is_aggregation)
@lazy_parametrize("failing", lambda: [None, "k-alpha", "k-beta"])
async def test_i_key_labels_are_the_answering_keys(monkeypatch, name, failing):
    """One multi-key coverage report for every multi-key tool: ``_key_labels`` is exactly
    the keys whose results are included (configuration order), and each failed key is
    under ``errors`` as ``"<label>: <reason>"``."""
    up = uh.FakeUpstream(
        hosts_by_key=_two_key_hosts(),
        failing_keys=frozenset({failing}) if failing else frozenset(),
    )
    payload = uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
    assert isinstance(payload, dict), name
    assert not {"key_label", "key_labels"} & set(payload), f"{name}: unprefixed key fields"
    answering = [k.label for k in _KEYS if k.key != failing]
    assert payload.get("_key_labels") == answering, (
        f"{name} (failing={failing}): _key_labels={payload.get('_key_labels')!r}, "
        f"answering keys {answering}"
    )
    _assert_by_key_is_answering(name, payload)
    key_errors = [
        e
        for e in payload.get("errors") or []
        if _key_error_text(e).startswith(tuple(f"{k.label}: " for k in _KEYS))
    ]
    if failing is None:
        assert key_errors == [], f"{name}: key errors without a failing key: {key_errors}"
    else:
        label = next(k.label for k in _KEYS if k.key == failing)
        texts = [_key_error_text(e) for e in key_errors]
        assert len(texts) == 1, f"{name}: failed key {label!r} not reported once: {texts}"
        assert texts[0].startswith(f"{label}: ") and "lacks scope" in texts[0], texts


@tool_batches(
    "name",
    _multi_key_candidates,
    member=_is_aggregation,
    eligible=_eligible_i_by_key_kept_for_envelope_less_keys,
)
async def test_i_by_key_kept_for_envelope_less_keys(monkeypatch, name):
    """``byKey == _key_labels`` also when a key's body carries nothing beside its
    records (no traceId / httpStatusCode): every answering key has a byKey entry (``{}``),
    in every tool that reports byKey at all."""
    normal = uh.result_payload(
        await _call(monkeypatch, name, uh.FakeUpstream(hosts_by_key=_two_key_hosts()), keys=_KEYS)
    )
    if not (isinstance(normal, dict) and "byKey" in normal):
        raise AssertionError("inapplicable case was not filtered before batching")
    for failing in (None, "k-beta"):
        up = uh.FakeUpstream(
            hosts_by_key=_two_key_hosts(),
            bare_envelope=True,
            failing_keys=frozenset({failing}) if failing else frozenset(),
        )
        payload = uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
        assert isinstance(payload, dict) and isinstance(payload.get("byKey"), dict), (
            f"{name} (failing={failing}): byKey missing for envelope-less keys: "
            f"{sorted(payload) if isinstance(payload, dict) else payload!r}"
        )
        _assert_by_key_is_answering(name, payload)


@tool_batches(
    "name", lambda: _lz_READ_TOOLS(), eligible=_eligible_k_unexpected_shape_is_never_an_empty_result
)
async def test_k_unexpected_shape_is_never_an_empty_result(monkeypatch, name):
    if name in NO_UPSTREAM:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="shape", error_resolution=name in PRIMARY_RESOLUTION)
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError:
        return
    if not any(s.body == {"unexpectedShape": "probe-shape"} for s in up.served):
        return  # binary endpoints keep answering bytes; nothing JSON-shaped to check
    if name in EVIDENCE_PRODUCT:
        # a derived document does not repeat the upstream body: the failed source describes
        # the shape (its keys) and the request instead of vanishing into an empty result
        problems = _evidence_shape_problems(uh.result_payload(res), up)
        assert problems == [], f"{name}: " + "; ".join(problems[:4])
        return
    text = uh.all_strings(uh.result_payload(res))
    assert "probe-shape" in text, (
        f"{name}: an unexpected upstream shape vanished into a result: {text[:200]}"
    )


@tool_batches("name", lambda: _lz_HOST_TOOLS())
async def test_l_host_scoped_tool_uses_the_owning_key(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key=_beta_owns_target())
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), "host": uh.HOST}
    await _call(monkeypatch, name, up, args, keys=_KEYS)
    prim = PRIMARY_RESOLUTION.get(name)
    mine = [
        s
        for s in up.served
        if not s.resolution or (prim and "/proxy/" in s.path and s.path.endswith(prim))
    ]
    wrong = sorted({f"{s.method} {s.path}" for s in mine if s.api_key != "k-beta"})
    assert wrong == [], f"{name}: requests for a beta-owned console rode another key: {wrong}"
    assert mine, f"{name}: no upstream call made"


@tool_batches("name", lambda: _lz_READ_TOOLS(), eligible=_eligible_m_repeated_page_guard)
async def test_m_repeated_page_guard(monkeypatch, name):
    if name in NO_UPSTREAM or name in RAW_RELAY:
        raise AssertionError("inapplicable case was not filtered before batching")
    up = uh.FakeUpstream(mode="paged", repeat_pages=True)
    try:
        res = await _call(monkeypatch, name, up)
    except ToolError:
        return
    payload = uh.result_payload(res)
    if '"incomplete": true' not in uh.all_strings(payload):
        counts = _probe_counts(payload)
        dupes = sum(n - 1 for n in counts.values())
        assert dupes == 0, f"{name}: repeated pages returned as a complete result ({dupes} dupes)"
    # Incomplete or not, the repeated page itself is never appended: no list carries a
    # record more often than the same tool's list does on a normal multi-page upstream
    # (a tool may legitimately present one record several times, e.g. one match per field).
    baseline_up = uh.FakeUpstream(mode="paged")
    try:
        baseline = uh.result_payload(await _call(monkeypatch, name, baseline_up))
    except ToolError:
        baseline = None
    allowed = max(_max_multiplicity(baseline), 1)
    got = _max_multiplicity(payload)
    assert got <= allowed, (
        f"{name}: a repeated page was appended (a record appears {got}x in one list; "
        f"{allowed}x on a normal multi-page upstream)"
    )


def __getattr__(name: str):
    """Forward lazy catalog attributes (TOOLS, READ_TOOLS, WRITE_TOOLS, ...) to support."""
    return _support.__getattr__(name)
