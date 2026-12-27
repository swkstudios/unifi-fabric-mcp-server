"""Shared harness, policies, fakes and lazy catalog helpers for cross-tool invariant tests.

Split from ``tests/test_cross_tool_invariants.py`` so the invariant tests run in four
balanced modules without duplicating helpers or building the tool catalog at import time.
"""

# ruff: noqa: F401

from __future__ import annotations

import asyncio
import base64
import binascii
import functools
import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import jsonschema
import pytest
from fastmcp.exceptions import ToolError

from tests import test_spec_conformance as sc  # noqa: E402
from tests import tool_args
from tests import upstream_harness as uh
from tests._tool_catalog import LazyCatalog, lazy_parametrize, tools_by_name
from tests._tool_classes import class_axis, tool_batches
from unifi_fabric import families, read_only, refusals, route_secrets, server
from unifi_fabric import read_post_routes as _read_post_routes  # noqa: E402
from unifi_fabric.audit_vocabulary import mask_path
from unifi_fabric.client import is_dry_run_preview
from unifi_fabric.config import APIKeyConfig
from unifi_fabric.families.carrier import carrier_fabric as _carrier_fabric
from unifi_fabric.families.connector import connector as _connector
from unifi_fabric.families.mobility import mobility as _mobility
from unifi_fabric.families.network import network_mobile_wan as _network_mobile_wan
from unifi_fabric.families.statistics import system_log as _system_log
from unifi_fabric.redaction import MASKED_FIELDS_KEY, REDACTION_MASK, is_credential_field
from unifi_fabric.secret_scrub import scrub
from unifi_fabric.shared_shapes import _incident_document as _ie
from unifi_fabric.shared_shapes import _pagination
from unifi_fabric.shared_shapes._history_common import epoch_warnings as _epoch_warnings
from unifi_fabric.write_body import IDENTITY_FIELDS

LARGE_LIST_ITEMS = (
    max(
        _pagination.DRAIN_PAGE_SIZE,
        _system_log.DRAIN_PAGE_SIZE,
        _carrier_fabric._MAX_PAGE_SIZE,
        _mobility._MAX_PAGE_SIZE,
    )
    + 1
)


def _usage_workflows() -> str:
    return (_ROOT / "docs/TOOL-USAGE.md").read_text().split("## create_network")[0]


def _tools() -> dict[str, Any]:
    return tools_by_name()


@functools.cache
def _lz_TOOLS():
    return _tools()


def _is_read(tool: Any) -> bool:
    ann = tool.annotations
    return bool(ann and getattr(ann, "read_only_hint", None))


@functools.cache
def _lz_READ_TOOLS():
    return sorted(n for n, t in _lz_TOOLS().items() if _is_read(t))


@functools.cache
def _lz_WRITE_TOOLS():
    return sorted(n for n, t in _lz_TOOLS().items() if not _is_read(t))


_ROOT = Path(__file__).resolve().parents[1]


NO_UPSTREAM = {
    "list_configured_api_keys": "reports the server's own key configuration",
    "get_server_diagnostic_bundle": (
        "reports the server's own diagnostics from local state; its opt-in live probes "
        "summarize each read as a status and count (tests/test_diagnostic_bundle.py)"
    ),
    "get_event_stream_status": "reports the recorded stream compatibility and local listeners",
}


DERIVED = {
    "get_unifi_placement_snapshot": "documented sanitized placement projection (schema v1)",
    "get_fleet_summary": "documented counts/rollups across the fleet",
    "get_innerspace_summary": "documented counts/rollup of the InnerSpace project",
    "collect_protect_device_changes": "documented add/remove/modify diff of snapshots",
    "collect_network_incident_evidence": (
        "documented closed incident-evidence document built from the system-log classes"
    ),
    "collect_protect_incident_evidence": (
        "documented closed incident-evidence document built from the Protect event feed"
    ),
    "read_recent_events": "documented buffer/listener state; upstream calls only resolve host/site",
    "diagnose_wifi": (
        "documented read-only Wi-Fi report composed from stat/device, stat/sta and the Wi-Fi "
        "statistics, connectivity, neighbour, WLAN, channel and spectrum reads; it returns "
        "only the fields its rules use, never an upstream body or key material "
        "(tests/test_wifi_diagnosis.py)"
    ),
}


EVIDENCE_PRODUCT = {
    "collect_network_incident_evidence": "network",
    "collect_protect_incident_evidence": "protect",
}


MULTI_SOURCE_COMPOSITE = {"list_site_warnings"}


SELECT = {
    "list_camera_detection_zones": "returns the camera's reported zone and line arrays",
    "update_device_radio": "selects one AP and exposes its post-write operating radio fields",
    "set_ap_outdoor_mode": "selects one AP and returns its outdoor_mode_override",
    "update_device_ip_settings": "selects one device and returns its config_network",
    "set_device_led": "selects one device and returns its requested LED override fields",
    "get_arm_profile": "picks the profile with arm_profile_id out of the arm-profile list",
    "get_port_automation": "picks the automation with automation_id out of the list",
    "get_vpn_server": "picks the server with server_id out of the drained VPN server list",
    "get_radius_profile": "picks the profile with profile_id out of the drained RADIUS list",
    "get_wlan_group": "picks the group with group_id out of the Classic wlangroup list",
    "get_client_link_diagnostics": "picks the client by MAC out of the active-client stats",
    "search_across_sites": "returns only the device/client records matching the query",
    "search_device_fleet": "returns only the fleet devices matching the query",
    "list_innerspace_devices": "returns the device shapes selected out of the project",
    "update_innerspace_plan": "picks the plan with plan_id out of the project document",
    "list_wan_interfaces": "keeps only the wan subsystem entries of stat/health",
    "get_setting": "picks the setting group with setting_key out of the settings list",
    "get_device_port_state": "picks the device by id out of stat/device (port_table)",
    "get_device_replacement_options": "resolves a device out of stat/device, then reads candidates",
    "get_device_stp_state": "picks the device by id out of stat/device (STP fields)",
    "get_traffic_route": "picks the route with route_id out of the v2 traffic-route list",
    "get_ap_group": "picks the group with group_id out of the v2 apgroups list",
    "get_door_lock": "resolves lock_id in the GET /locks list, then reads that one lock",
    "list_door_lock_unlock_events": "resolves lock_id in GET /locks, then lists its events",
}


AUXILIARY: dict[str, tuple[str, ...]] = {
    "get_device_replacement_options": ("/stat/device",),
    "block_client": ("/clients/",),
    "unblock_client": ("/clients/",),
    "reconnect_client": ("/clients/",),
    "create_network": ("/rest/portconf",),
    "list_port_profiles": ("/rest/networkconf",),
    "get_port_profile": ("/rest/networkconf",),
    "update_port_profile": ("/rest/networkconf", "/rest/portconf/"),
    "allow_network_on_port_profile": ("/rest/networkconf", "/rest/portconf/"),
    "exclude_network_on_port_profile": ("/rest/networkconf", "/rest/portconf/"),
    "attach_carrier_subscriber_host": ("/carrier/subscribers/",),
    "assign_carrier_subscriber_plan": ("/carrier/subscribers/",),
    "suspend_carrier_subscriber": ("/carrier/subscribers/",),
    "resume_carrier_subscriber": ("/carrier/subscribers/",),
    "update_arm_profile_settings": ("/nvrs",),
    # N07: the VPN server id is resolved in Classic networkconf before the v2 read.
    "get_openvpn_client_config": ("/rest/networkconf",),
    "list_wireguard_users": ("/rest/networkconf",),
}


PRIMARY_RESOLUTION = {
    "list_hosts": "/v1/hosts",
    "list_sites": "/v1/sites",
    "list_local_sites": "/integration/v1/sites",
    "list_all_sites_aggregated": "/v1/sites",
    # Its only upstream requests resolve host and site; the result is local buffer state.
    "read_recent_events": "/integration/v1/sites",
}


RAW_RELAY = {
    "get_camera_private",
    "get_protect_alarm_manager_mode",
    "update_camera_private",
    "rename_camera_detection_zone",
    "list_ptz_presets",
    "list_ptz_patrols",
    "get_nvr_private",
    "update_nvr",
    "get_sensor_private",
    "update_sensor_private",
    "export_camera_video",
    "reboot_protect_device",
    "adopt_protect_device",
    "unadopt_protect_device",
    "clear_sensor_tamper",
    "fabric_connector_get",
    "fabric_connector_post",
    "fabric_connector_put",
    "fabric_connector_patch",
    "fabric_connector_delete",
}


UNWRAP_DEVICES = {"list_all_devices", "search_device_fleet"}


@pytest.fixture(autouse=True)
def _quiet_logs():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


async def _call(
    monkeypatch,
    name: str,
    upstream: uh.FakeUpstream,
    args: dict | None = None,
    env: dict[str, str] | None = None,
    keys: list[APIKeyConfig] | None = None,
):
    for k, v in {**tool_args.TOOL_ENV.get(name, {}), **(env or {})}.items():
        monkeypatch.setenv(k, v)
    uh.install(monkeypatch, upstream, keys=keys)
    # Discovery proxies call a cloned app and bypass install's production-call
    # wrapper. Prepare here too; direct calls receive the same idempotent setup.
    tool_args.prepare_upstream(name, upstream)
    call_args = tool_args.generated_args(_lz_TOOLS()[name]) if args is None else args
    if args is None and name == "fabric_connector_get":
        # Write-class sweeps must exercise this mixed relay's mutating route.
        # Explicit caller arguments still cover ordinary GETs verbatim.
        call_args = {**call_args, "path": f"protect/api/cameras/{uh.ARG_ID}/enable-control"}
    return await server.mcp.call_tool(name, call_args)


def _expected_records(name: str, upstream: uh.FakeUpstream) -> list[tuple[str, Any]]:
    """(path, record) pairs the tool's response must carry verbatim."""
    out: list[tuple[str, Any]] = []
    served = [s for s in upstream.served if 200 <= s.status < 300]
    prim = PRIMARY_RESOLUTION.get(name)
    for s in served:
        if isinstance(s.body, bytes | str):
            continue
        if s.resolution and not (prim and s.path.endswith(prim)):
            continue
        if any(a in s.path for a in AUXILIARY.get(name, ())) and s.method == "GET":
            continue
        if name in _lz_WRITE_TOOLS() and s.method == "GET":
            continue  # write tools: their write responses are the result contract
        for rec in uh.upstream_records(s.body):
            out.append((s.path, rec))
    return out


def _identity(rec: Any) -> tuple[str, Any] | None:
    if not isinstance(rec, dict):
        return None
    for key in ("probe", "id", "_id", "mac", "key", "siteId"):
        if rec.get(key) is not None:
            return key, rec[key]
    return None


def _nested_objects(obj: Any) -> list[dict]:
    out: list[dict] = []
    stack = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            out.append(node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return out


def _fidelity_violations(name: str, payload: Any, upstream: uh.FakeUpstream) -> list[str]:
    problems: list[str] = []
    index = uh.PayloadIndex(payload)
    records = _expected_records(name, upstream)
    if name in UNWRAP_DEVICES:
        flat = []
        for path, wrapper in records:
            if isinstance(wrapper, dict) and isinstance(wrapper.get("devices"), list):
                extra = {f"_{k}": v for k, v in wrapper.items() if k != "devices"}
                flat += [(path, {**d, **extra}) for d in wrapper["devices"]]
            else:
                flat.append((path, wrapper))
        records = flat
    if name in SELECT:
        # Every upstream object (at any depth) the tool returns must come back verbatim.
        # Checked from the returned side: an identity key such as ``mac`` also names
        # reference objects (a parent_device, an uplink, a downlink row) nested in records
        # the tool did NOT select, so a served object sharing an identity with a returned
        # one is not evidence that the returned one was altered.
        served: dict[tuple[str, Any], list[tuple[str, Any]]] = {}
        for path, rec in records:
            for obj in _nested_objects(rec):
                ident = _identity(obj)
                if ident is not None:
                    served.setdefault(ident, []).append((path, obj))
        selected = 0
        for returned in _nested_objects(payload):
            ident = _identity(returned)
            if ident is None or ident not in served:
                continue
            selected += 1
            if not any(uh.strip_additive(returned, obj) == obj for _, obj in served[ident]):
                problems.append(f"selected object altered from {served[ident][0][0]} ({ident})")
        if records and not selected:
            problems.append("no upstream record returned by a selection tool")
        return problems
    for path, rec in records:
        if not index.contains(rec):
            problems.append(f"record from {path} missing or altered: {json.dumps(rec)[:160]}")
    return problems


def _decoded_leaves(payload: Any) -> list[bytes]:
    """Every string leaf of ``payload`` that is valid base64, decoded."""
    out: list[bytes] = []
    for leaf in _string_leaves(payload):
        if len(leaf) < 8:
            continue
        try:
            out.append(base64.b64decode(leaf, validate=True))
        except (binascii.Error, ValueError):
            continue
    return out


def _binary_problems(name: str, payload: Any, upstream: uh.FakeUpstream) -> list[str]:
    """Every binary body the upstream served comes back byte-for-byte (decoded)."""
    bodies = [s for s in upstream.served if 200 <= s.status < 300 and isinstance(s.body, bytes)]
    decoded = _decoded_leaves(payload) if bodies else []
    return [
        f"{s.path}: {len(s.body)} served bytes not returned exactly"
        for s in bodies
        if not any(d == s.body for d in decoded)
    ]


BINARY_TOOLS = (
    "export_camera_video",
    "get_camera_snapshot",
    "get_recognition_group_image",
    "get_thumbnail",
    "get_innerspace_asset",
    "download_packet_capture",
)


async def _eligible_a_upstream_fields_pass_through(name):
    if name in NO_UPSTREAM or name in DERIVED:
        return False
    return True


async def _eligible_a_single_object_envelope_is_returned_whole(monkeypatch, name):
    """A read answered by ONE single-object envelope (``{data: {...}, httpStatusCode,
    traceId}``) returns that envelope verbatim, never just ``data`` and never re-wrapped
    under a tool-owned key (``{device: ...}``): the envelope fields are upstream data."""
    if name in NO_UPSTREAM or name in DERIVED or name in SELECT:
        return False
    up = uh.FakeUpstream()
    uh.result_payload(await _call(monkeypatch, name, up))
    primary = [
        s
        for s in up.served
        if 200 <= s.status < 300 and (not s.resolution) and isinstance(s.body, dict)
    ]
    if len(primary) != 1 or not isinstance(primary[0].body.get("data"), dict):
        return False
    return True


def _served_once(up: uh.FakeUpstream, suffix: str) -> list[Any]:
    """Records served on paths ending with ``suffix``, each distinct page counted once."""
    seen: set[tuple[str, str]] = set()
    out: list[Any] = []
    for s in up.served:
        if not 200 <= s.status < 300 or isinstance(s.body, bytes | str):
            continue
        if not s.path.endswith(suffix) or (s.path, s.query) in seen:
            continue
        seen.add((s.path, s.query))
        out.extend(uh.upstream_records(s.body))
    return out


def _served_pages(up: uh.FakeUpstream, method: str, suffix: str, within: str = "") -> list[Any]:
    """Records served to ``method`` requests on paths ending with ``suffix`` (whose query holds
    ``within``), each distinct page counted once (a page served again is not read twice)."""
    seen: set[tuple[str, str]] = set()
    out: list[Any] = []
    for s in up.served:
        if s.method != method or not 200 <= s.status < 300 or isinstance(s.body, bytes | str):
            continue
        if not s.path.endswith(suffix) or within not in s.query:
            continue
        # a page the upstream served again (the same body for another request) counts once
        page = (s.path, json.dumps(s.body, sort_keys=True, default=str))
        if page in seen:
            continue
        seen.add(page)
        out.extend(uh.upstream_records(s.body))
    return out


_EVIDENCE_NATIVE_FIELDS = {
    "network": {
        "key": "key",
        "event": "event",
        "category": "category",
        "subcategory": "subcategory",
        "severity": "severity",
        "type": "type",
        "status": "status",
        "target": "target",
    },
    "protect": {
        "type": "type",
        "category": "category",
        "score": "score",
        "end_epoch_ms": "end",
    },
}


def _evidence_problems(payload: Any, up: uh.FakeUpstream, product: str) -> list[str]:
    """The contract an incident-evidence document owes in place of pass-through: a closed
    schema, complete accounting per source, provenance on every record, scrubbed error text
    that names the request, no invented fields and truthful truncation. The verbatim native
    view stays available through the native event tools."""
    p: list[str] = []
    if not isinstance(payload, dict) or payload.get("dryRun") is True:
        return ["no evidence document was returned"]
    # 1. closed schema (the committed JSON Schema, then the models' own rules)
    committed = json.loads((_ROOT / _ie.SCHEMA_PATH).read_text())
    try:
        jsonschema.validate(payload, committed)
        _ie.validate_document(payload)
    except Exception as exc:  # noqa: BLE001 - any validation failure is a problem
        return [f"document is not valid against the closed schema: {str(exc)[:200]}"]
    if payload["product"] != product:
        p.append(f"product {payload['product']} != {product}")
    if payload["causality"] != "not_assessed":
        p.append("a causal claim")
    # 7. `_warnings` is a documented derivation, never an invented field: it equals the
    # repo-wide epoch warnings of the requested bounds and is absent for a plausible window;
    # an ISO window bound is null only when its epoch value cannot be rendered
    window = payload["requested_window"]
    derived = _epoch_warnings(
        start=window["start_epoch_ms"] // 1000, end=window["end_epoch_ms"] // 1000
    )
    if payload.get("_warnings", []) != derived:
        p.append(f"_warnings {payload.get('_warnings')!r} != the epoch warnings {derived!r}")
    for bound in ("start", "end"):
        if (window[bound] is None) != (_ie.window_iso(window[f"{bound}_epoch_ms"]) is None):
            p.append(f"requested_window.{bound} is null but its epoch value is representable")
    sources = {s["source_id"]: s for s in payload["sources"]}
    records_by_source: dict[str, list[dict[str, Any]]] = {sid: [] for sid in sources}
    for rec in payload["records"]:
        # 3. provenance on every record, naming a declared source
        src = sources.get(rec["source_id"])
        prov = rec["provenance"]
        if src is None or prov["source_id"] != rec["source_id"] or prov["route"] != src["route"]:
            p.append(f"{rec['evidence_id']}: provenance does not name a declared source route")
            continue
        records_by_source[rec["source_id"]].append(rec)
    for sid, src in sources.items():
        cov = src["coverage"]
        if cov["retention"] != "unknown":
            p.append(f"{sid}: retention is claimed")
        if src["outcome"] in _ie._FAILED_OUTCOMES:  # noqa: SLF001
            # 4. a failure is never empty, names the request and carries scrubbed text
            failure = src["failure"]
            if not failure["message"] or not re.search(r"\b(GET|POST) /", failure["message"]):
                p.append(f"{sid}: failure message does not name the method and path")
            if scrub(failure["message"]) != failure["message"]:
                p.append(f"{sid}: failure message carries an unscrubbed secret")
            continue
        method, _, route = src["route"].partition(" ")
        suffix = (
            f"/system-log/{src['scope']['log_class']}"
            if product == "network"
            else "/proxy/protect/api/events"
        )
        camera = src["scope"].get("camera_id") or ""
        served = [r for r in _served_pages(up, method, suffix, camera)]
        counts = src["counts"]
        # 2. complete accounting: every row served is a record, a counted duplicate or a
        # counted malformed row, and every served native id is a record of this source
        if counts["retrieved"] != len(served):
            p.append(f"{sid}: retrieved {counts['retrieved']} != {len(served)} served")
        if (
            counts["records"] + counts["duplicates_dropped"] + counts["malformed"]
            != (counts["retrieved"])
        ):
            p.append(f"{sid}: records + duplicates + malformed != retrieved")
        recs = records_by_source[sid]
        distinct_ids: dict[str, set[str]] = {}
        idless: set[str] = set()
        for row in served:
            if not isinstance(row, dict):
                continue
            digest = json.dumps(row, sort_keys=True, default=str)
            rid = row.get("id")
            if isinstance(rid, str | int) and not isinstance(rid, bool) and str(rid):
                distinct_ids.setdefault(str(rid), set()).add(digest)
            else:
                idless.add(digest)
        for rid, rows in distinct_ids.items():
            kept = [r for r in recs if r["provenance"]["record_id"] == rid]
            if len(kept) != len(rows):
                p.append(f"{sid}: id {rid} served as {len(rows)} distinct row(s), {len(kept)} kept")
        # every served id-less row is exactly one record (never skipped, never merged)
        if len([r for r in recs if r["provenance"]["record_id"] is None]) != len(idless):
            p.append(f"{sid}: {len(idless)} id-less rows served, records differ")
        # 5. no invented fields: each kept attribute is a native value (or null)
        native = _EVIDENCE_NATIVE_FIELDS[product]
        by_id = {str(r["id"]): r for r in served if isinstance(r, dict) and r.get("id")}
        for rec in recs:
            row = by_id.get(rec["provenance"]["record_id"] or "")
            if row is None:
                continue
            for attr, field in native.items():
                got = rec["attributes"][attr]
                if got is not None and got != row.get(field):
                    p.append(f"{rec['evidence_id']}: {attr}={got!r} is not the native {field}")
            if rec["time"]["status"] in ("in_window", "out_of_window") and not (
                row.get(rec["time"]["field"]) is not None
            ):
                p.append(f"{rec['evidence_id']}: a time was invented for an absent field")
    # 6. truthful truncation: a repeated page is flagged, an uncapped complete drain is not
    truncated = [
        s
        for s in payload["sources"]
        if s["pagination"] and s["pagination"]["truncated"] == "truncated"
    ]
    if bool(truncated) != payload["incomplete"]:
        p.append("incomplete does not match the truncated sources")
    if up.repeat_pages and payload["sources"] and not payload["incomplete"]:
        p.append("a repeating upstream was not reported incomplete")
    # an upstream that serves its pages cleanly (every page once, to a final one) is drained
    # completely: no cap was set, so nothing may be reported incomplete
    clean = up.mode in ("paged", "big") and not (
        up.repeat_pages or up.ignore_offset or up.clamp_limit
    )
    if clean and payload["incomplete"]:
        p.append("an uncapped complete drain was reported incomplete")
    for src in truncated:
        if src["outcome"] != "partial" or src["coverage"]["window_coverage"] != "unknown":
            p.append(f"{src['source_id']}: truncated but not partial with unknown coverage")
    return p


def _evidence_shape_problems(payload: Any, up: uh.FakeUpstream) -> list[str]:
    """The evidence replacement for (k): an upstream answer of an unexpected shape is a
    ``parse_failed`` source, described by shape only (its keys, never its values), naming the
    request, with the HTTP status the upstream answered; never an empty or complete source."""
    if not isinstance(payload, dict) or "sources" not in payload:
        return ["no evidence document was returned"]
    p: list[str] = []
    served = [s for s in up.served if s.body == {"unexpectedShape": "probe-shape"}]
    for src in payload["sources"]:
        if src["outcome"] != "parse_failed":
            p.append(f"{src['source_id']}: an unexpected shape became {src['outcome']}")
            continue
        failure = src["failure"]
        if failure["http_status"] not in {s.status for s in served}:
            p.append(f"{src['source_id']}: http_status {failure['http_status']} not the answer's")
        if "unexpectedShape" not in failure["message"] or "probe-shape" in failure["message"]:
            p.append(f"{src['source_id']}: the shape is not described by its keys only")
        if not re.search(r"\b(GET|POST) /", failure["message"]):
            p.append(f"{src['source_id']}: the message does not name the request")
    if payload["status"] != "failed" or payload["records"]:
        p.append(f"status {payload['status']} with {len(payload['records'])} record(s)")
    return p


def _evidence_write_body_problems(
    payload: Any, expected: Any, write: uh.Served, product: str = "network"
) -> list[str]:
    """The evidence replacement for (w) on the write-classified collector: a 2xx answer that
    is not a JSON listing is never raised. It is a ``parse_failed`` source carrying the
    answered status and the body verbatim (after the scrubber); a bare empty array is a
    legitimate empty listing."""
    if not isinstance(payload, dict) or "sources" not in payload:
        return [f"no evidence document for body {expected!r}"]
    p: list[str] = []
    src = payload["sources"][0]
    if isinstance(expected, list):
        if (src["outcome"], payload["status"]) != ("empty", "empty") or src["counts"]["retrieved"]:
            p.append(f"an empty array listing became {src['outcome']}")
        return p
    if src["outcome"] != "parse_failed" or payload["status"] != "failed":
        return [f"body {expected!r} became {src['outcome']}"]
    failure = src["failure"]
    if failure["http_status"] != write.status:
        p.append(f"http_status {failure['http_status']} != the answered {write.status}")
    said = "an empty body" if expected is None else json.dumps(expected)
    if said not in failure["message"] and str(expected) not in failure["message"]:
        p.append(f"the body {expected!r} is not carried verbatim in the failure")
    if not re.search(r"\bPOST /", failure["message"]):
        p.append("the failure does not name the method and path")
    return p


def _derived_problems(name: str, payload: Any, up: uh.FakeUpstream) -> list[str]:
    """Each documented derived output's counts/rollups match the drained input."""
    p: list[str] = []
    if name in EVIDENCE_PRODUCT:
        p += _evidence_problems(payload, up, EVIDENCE_PRODUCT[name])
    elif name == "get_fleet_summary":
        hosts = _served_once(up, "/v1/hosts")
        sites = _served_once(up, "/v1/sites")
        wrappers = _served_once(up, "/v1/devices")
        devices = sum(
            len(w["devices"]) if isinstance(w, dict) and isinstance(w.get("devices"), list) else 1
            for w in wrappers
        )
        if payload.get("hosts") != len(hosts):
            p.append(f"hosts {payload.get('hosts')} != {len(hosts)} drained")
        if payload.get("sites") != len(sites):
            p.append(f"sites {payload.get('sites')} != {len(sites)} drained")
        total = (payload.get("devices") or {}).get("total")
        if total != devices:
            p.append(f"devices.total {total} != {devices} drained")
        by_status = sum(((payload.get("devices") or {}).get("byStatus") or {}).values())
        if by_status != devices:
            p.append(f"byStatus sums to {by_status}, not {devices}")
    elif name == "get_innerspace_summary":
        bodies = [r for r in _served_once(up, "/project") if isinstance(r, dict)]
        project = bodies[0].get("data", bodies[0]) if bodies else {}
        for field, src in (
            ("shape_total", "shapes"),
            ("plan_count", "plans"),
            ("product_count", "products"),
        ):
            want = len(project.get(src) or [])
            if payload.get(field) != want:
                p.append(f"{field} {payload.get(field)} != {want} in the project")
        if payload.get("shape_total") != sum((payload.get("shape_counts") or {}).values()):
            p.append("shape_counts do not sum to shape_total")
    elif name == "collect_protect_device_changes":
        # identical snapshots on every poll: the documented diff is empty and complete
        if payload.get("changes") != [] or payload.get("_truncated") is not False:
            p.append(f"unchanged devices reported as changes: {str(payload)[:160]}")
    elif name == "get_unifi_placement_snapshot":
        topo = payload.get("topology") or []
        withheld = (payload.get("_withheld") or {}).get("topology.display_name") or {}
        for kind, suffix in (("protect_camera", "/cameras"), ("protect_sensor", "/sensors")):
            served = _served_once(up, suffix)
            want = len(served)
            nodes = [t for t in topo if isinstance(t, dict) and t.get("kind") == kind]
            if len(nodes) != want:
                p.append(f"{kind} {len(nodes)} != {want} served")
            # a served name is either projected or counted as withheld: never dropped silently
            named = sum(1 for r in served if isinstance(r, dict) and str(r.get("name") or ""))
            shown = sum(1 for t in nodes if t.get("display_name"))
            if shown + sum(withheld.values()) < named:
                p.append(f"{kind}: {named - shown} names dropped without a _withheld count")
    elif name == "diagnose_wifi":
        summary = payload.get("summary") if isinstance(payload, dict) else None
        if not isinstance(summary, dict) or payload.get("readOnly") is not True:
            return [f"no diagnosis document: {str(payload)[:160]}"]
        devices = [d for d in _served_once(up, "/stat/device") if isinstance(d, dict)]
        access_points = [d for d in devices if isinstance(d.get("radio_table_stats"), list)]
        if summary["accessPointsChecked"] + summary["accessPointsNotAssessed"] != len(
            access_points
        ):
            p.append(
                f"{summary['accessPointsChecked']} checked + "
                f"{summary['accessPointsNotAssessed']} not assessed != "
                f"{len(access_points)} APs served"
            )
        wireless = [
            c
            for c in _served_once(up, "/stat/sta")
            if isinstance(c, dict) and c.get("is_wired") is False
        ]
        if summary["wirelessClientsChecked"] != len(wireless):
            p.append(
                f"wirelessClientsChecked {summary['wirelessClientsChecked']} != {len(wireless)}"
            )
        if summary["findingCount"] != len(payload["findings"]):
            p.append("findingCount does not match the findings list")
    elif name == "read_recent_events":
        # No product stream is supported: the documented answer is the unsupported state,
        # never an empty event list that could pass for a quiet stream. Fail closed: when any
        # product becomes supported, assert that events[].event is verbatim against the served
        # frames (pass-through holds for buffered events) before the state assertion is relaxed.
        from unifi_fabric.stream_buffers import COMPATIBILITY

        record = COMPATIBILITY.get(payload.get("product") or "network")
        if payload.get("state") != "unsupported" or "events" in payload:
            p.append(f"unsupported stream not reported as such: {str(payload)[:160]}")
        elif record is not None and payload.get("use_instead") != list(record.fallback_tools):
            p.append("use_instead does not name the recorded fallback tools")
    else:
        p.append("derived tool without a count check")
    return p


_WRITE_SAFETY_PROPERTIES = frozenset({"e", "n", "w", "aa", "ba", "dd", "bm", "bn", "l15"})


_DERIVED_WRITE_CONTROL = "delete_static_route"


def _derived_write_tools() -> list[str]:
    """The DERIVED tools that are writes (empty today; a future one is exercised at once)."""
    return sorted(set(DERIVED) & set(_lz_WRITE_TOOLS()))


async def _assert_derived_write_contract(monkeypatch, name):
    """The full write contract of one write tool: it is in the write set every write-safety
    property selects from, reaches its write, raises the client's error (never an absorbed
    source failure) on an uncertain outcome, and is sent exactly once. A DERIVED tool also
    passes its count check on the real payload."""
    from fastmcp.exceptions import ToolError

    from tests import test_invariants_delta15_write_outcomes as l15

    # (w) and (n) select from the write set; (l15) from the whole catalog
    assert name in _lz_W_WRITE_TOOLS(), f"{name}: not in the write set"
    assert name in _lz_TOOLS()
    reached = uh.FakeUpstream()
    payload = uh.result_payload(await _call(monkeypatch, name, reached))
    assert reached.writes(), f"{name}: no write reached the upstream (property vacuous)"
    if name in DERIVED:
        # the count check runs on the real payload: the read-only properties never reach a write
        problems = _derived_problems(name, payload, reached)
        assert problems == [], f"{name}: " + "; ".join(problems[:4])
    for status in (500, 502, 503, 504):
        failing = uh.FakeUpstream(write_status=status, error_body='{"code":"boom"}')
        with pytest.raises(ToolError, match=str(status)):
            await _call(monkeypatch, name, failing)
        assert len(failing.writes()) == 1, f"{name}: HTTP {status} write sent twice"
    for failure in l15.FAILURES:
        up = l15.UncertainUpstream(failure, spare_read_posts=True)
        with pytest.raises(ToolError) as raised:
            await _call(monkeypatch, name, up)
        assert l15.WARNING in str(raised.value), f"{name}: {failure} outcome hidden"
        # read-POSTs are served (spare_read_posts); the write is what must be sent once
        sent = [e for e in up.served if uh.is_write_request(e.method, e.path, e.sent_json)]
        assert len(sent) == 1, f"{name}: {failure} sent {len(sent)} requests"


def _large_innerspace_project() -> dict[str, Any]:
    """A documented project envelope with a large, verbatim device-shape array."""
    shapes = [
        {
            "type": "device",
            "id": f"device-{i}",
            "planId": "plan-1",
            "productId": "uap-probe",
            "probe": f"innerspace-device-{i}",
        }
        for i in range(LARGE_LIST_ITEMS)
    ]
    shapes[-1]["blob"] = "x" * (1024 * 1024 + 7)
    return {
        "data": {
            "shapes": shapes,
            "plans": [{"id": "plan-1", "title": "Survey floor", "ordering": 0}],
            "products": [{"id": "uap-probe"}],
            "wallTypes": [],
            "attenuationObjectTypes": [],
            "project": {"id": "project-1", "title": "Survey project"},
        }
    }


def _innerspace_large_body_problems(name: str, payload: Any, up: uh.FakeUpstream) -> list[str]:
    """Check complete large InnerSpace shape handling for each consumer contract."""
    consumers = {
        "get_innerspace_project",
        "get_innerspace_summary",
        "get_unifi_placement_snapshot",
        "list_innerspace_devices",
    }
    if name not in consumers:
        return []
    bodies = [
        s.body
        for s in up.served
        if 200 <= s.status < 300
        and s.path.endswith("/innerspace/integration/v1/project")
        and isinstance(s.body, dict)
    ]
    if len(bodies) != 1:
        return [f"expected one InnerSpace project response, got {len(bodies)}"]
    project = bodies[0].get("data", bodies[0])
    if not isinstance(project, dict) or not isinstance(project.get("shapes"), list):
        return ["served InnerSpace project has no shapes array"]
    shapes = project["shapes"]
    devices = [
        shape for shape in shapes if isinstance(shape, dict) and shape.get("type") == "device"
    ]
    if name in {"get_innerspace_project", "list_innerspace_devices"}:
        index = uh.PayloadIndex(payload)
        missing = [
            shape.get("probe", shape.get("id", "<unknown>"))
            for shape in devices
            if not index.contains(shape)
        ]
        return (
            [f"{len(missing)} of {len(devices)} device shapes dropped or altered"]
            if missing
            else []
        )
    if not isinstance(payload, dict):
        return ["InnerSpace derived result is not an object"]
    if name == "get_innerspace_summary":
        counts = payload.get("shape_counts")
        if payload.get("shape_total") != len(shapes):
            return [f"shape_total {payload.get('shape_total')} != {len(shapes)} served shapes"]
        if not isinstance(counts, dict) or counts.get("device") != len(devices):
            return [f"shape_counts.device does not represent all {len(devices)} device shapes"]
        return []
    unprojected = payload.get("_unprojected")
    record_counts = (
        unprojected.get("placed_devices.record") if isinstance(unprojected, dict) else None
    )
    count = record_counts.get("no_position") if isinstance(record_counts, dict) else None
    if count != len(devices):
        return [f"_unprojected placed devices {count} != {len(devices)} served shapes"]
    return []


async def _eligible_b_large_bodies_return_complete(name):
    if name in NO_UPSTREAM:
        return False
    return True


def _probes(obj: Any) -> set[str]:
    out: set[str] = set()
    stack = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            p = node.get("probe")
            if isinstance(p, str):
                out.add(p)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return out


_ERROR_STATUSES = (400, 403, 404, 500)


async def _eligible_c_upstream_error_body_verbatim(name):
    if name in NO_UPSTREAM:
        return False
    return True


_NON_JSON_ERROR_BODIES = {
    "text": "upstream plain-text failure: request rejected without a JSON envelope",
    "empty": "",
    "huge": "upstream diagnostic: " + "x" * (1024 * 1024),
}


async def _eligible_c_non_json_error_bodies_reach_the_caller_verbatim(name):
    """Text, empty, and >1 MiB non-2xx bodies keep their original bytes for every tool.

    The JSON-only companion above cannot detect a client path that parses, masks, or
    truncates arbitrary error content before the MCP caller receives it.
    """
    if name in NO_UPSTREAM:
        return False
    return True


def _string_leaves(obj: Any) -> list[str]:
    out: list[str] = []
    stack = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return out


@functools.cache
def _lz_HOST_TOOLS():
    return sorted(
        n for n, t in _lz_TOOLS().items() if "host" in (t.parameters.get("properties") or {})
    )


@functools.cache
def _lz_SITE_TOOLS():
    return sorted(
        n for n, t in _lz_TOOLS().items() if "site" in (t.parameters.get("properties") or {})
    )


def _twin_hosts() -> list[dict]:
    twin = json.loads(json.dumps(uh.HOST_RECORD))
    twin["id"] = "0" * 54 + "FA0099:0000000099"
    return [uh.HOST_RECORD, twin]


_TOOLISH = re.compile(
    r"(?<![\w./{-])((?:list|get|create|update|delete|set|search|collect|query|compare|"
    r"fabric_connector|block|unblock|adopt|unadopt|enable|disable|siren|relay|speaker|"
    r"alarm_hub|ptz|start|patch|allow|exclude|bulk|execute|restart|locate|upgrade|"
    r"approve|reject|reconnect|attach|detach|assign|suspend|resume|pos|trigger|upload)"
    r"_[a-z0-9_]+)(?![\w(-])"
)


_NOT_TOOLS = {
    "get_settings",
    # named explicitly as aliases that do NOT exist ("there is no `list_vouchers`")
    "list_vouchers",
    "get_voucher",
}


def _all_descriptions() -> list[tuple[str, str]]:
    out = [("INSTRUCTIONS", server.INSTRUCTIONS)]
    for name, tool in _lz_TOOLS().items():
        out.append((name, tool.description or ""))
        for pname, prop in (tool.parameters.get("properties") or {}).items():
            out.append((f"{name}.{pname}", str(prop.get("description") or "")))
    return out


_GET_IT_FROM = re.compile(r"[Gg]et (?:it|them|one|ids?) from `?([a-z_]+)`?")


_MARKUP = re.compile(r"\]\(https?://|!\[|&lt;|&gt;|&amp;|</?[a-zA-Z][^>]*>")


_SCALAR_TWIN_UPDATES = {
    "update_protect_device_password": (
        "takes the password string (device_password) and sends {devicePassword}; "
        "the read record is never its argument"
    ),
}


_LIST_TWIN_UPDATES = {
    "update_switch_port_overrides": (
        "takes ports (per-port change objects) and remove_ports; _-prefixed keys inside a "
        "port change are dropped before the PUT "
        "(test_switch_port_overrides.test_additive_keys_in_requested_fields_are_never_written)"
    ),
    "update_teleport_settings": (
        "takes enabled and subnet_cidr; the PUT carries only those "
        "(test_network_vpn_dns, the teleport write tests)"
    ),
}


def _round_trip_pairs() -> list[tuple[str, str]]:
    from tests.test_return_shapes import READ_TO_WRITE

    pairs = dict(READ_TO_WRITE)
    for name in _lz_TOOLS():
        if name.startswith("get_"):
            twin = "update_" + name[4:]
            if (
                twin in _lz_TOOLS()
                and twin not in _SCALAR_TWIN_UPDATES
                and twin not in _LIST_TWIN_UPDATES
            ):
                pairs.setdefault(name, twin)
    return sorted(pairs.items())


def _object_param(tool: Any) -> str | None:
    """The write tool's object-typed parameter that takes the record (required first)."""
    props = tool.parameters.get("properties") or {}
    required = list(tool.parameters.get("required", []))
    proofs = tool_args.STATE_PROOF_ARGS.get(tool.name, frozenset())
    for pname in required + [p for p in props if p not in required]:
        if pname in proofs:
            continue
        spec = props.get(pname, {})
        types = {spec.get("type")} | {s.get("type") for s in spec.get("anyOf", [])}
        if "object" in types:
            return pname
    return None


def _keys(obj: Any) -> set[str]:
    out: set[str] = set()
    stack = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            out |= set(node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return out


_ROUND_TRIP_SCENARIOS: dict[str, dict[str, Any]] = {
    "normal": {},
    "aux_fail": {"fail_paths": ("/stat/health", "/rest/networkconf")},
}


_RESULT_FRAMING = uh.FRAMING | {"incomplete", "incompleteReason"}


_RENAMED = "probe-renamed"


def _record_of(payload: Any) -> Any:
    """The object a caller would edit and feed back: the record, out of a list envelope
    (``{"result": [...]}``, ``{data, totalCount}``, or the Classic REST ``{meta, data}``
    whose documented hand-off is "edit data[0]")."""
    obj = payload
    for wrapper in ("result", "data"):
        if isinstance(obj, dict) and wrapper in obj and set(obj) - {wrapper} <= _RESULT_FRAMING:
            obj = obj[wrapper]
    if isinstance(obj, list):
        obj = obj[0] if obj else {}
    return obj


async def _round_trip(monkeypatch, read_tool: str, write_tool: str, scenario: str) -> dict:
    """get -> modify one field -> update; what the read added and what the write sent."""
    read_up = uh.FakeUpstream(**_ROUND_TRIP_SCENARIOS[scenario])
    payload = uh.result_payload(await _call(monkeypatch, read_tool, read_up))
    upstream_keys = set().union(
        *[
            _keys(s.body)
            for s in read_up.served
            if s.body is not None and not isinstance(s.body, bytes | str)
        ]
    )
    added = {k for k in _keys(payload) if k.startswith("_") and k not in upstream_keys}
    obj = _record_of(payload)
    if isinstance(obj, dict):
        obj = {**obj, "name": _RENAMED}
    param = _object_param(_lz_TOOLS()[write_tool])
    args = tool_args.generated_args(_lz_TOOLS()[write_tool])
    if param is not None:
        args[param] = obj
    if write_tool == "update_device_tag" and isinstance(obj, dict) and obj.get("_id"):
        # Membership conversion must edit the tag read, not a generated other target.
        args["tag_id"] = obj["_id"]
    if write_tool == "update_port_profile" and isinstance(obj, dict):
        # The read and the write are served by separate harness controllers, and the write
        # resolves networkconf id fields against its own /rest/networkconf, which holds none
        # of the read's ids (one controller in practice; the resolution has its own tests in
        # test_network_services_proxy). The additive keys under test stay in the record.
        obj = {
            k: v
            for k, v in obj.items()
            if k
            not in ("native_networkconf_id", "voice_networkconf_id", "excluded_networkconf_ids")
        }
        args[param or "payload"] = obj
    write_up = uh.FakeUpstream()
    await _call(monkeypatch, write_tool, write_up, args)
    sent = [w.sent_json for w in write_up.writes() if w.sent_json is not None]
    return {
        "added": added,
        "added_to_record": {k for k in added if isinstance(obj, dict) and k in obj},
        "param": param,
        "writes": write_up.writes(),
        "sent": sent,
        "leaked": sorted(added & set().union(*[_keys(b) for b in sent])) if sent else [],
        "reached": any(_RENAMED in uh.all_strings(b) for b in sent),
    }


_SCALAR_TWIN_WRITES = {
    "update_protect_device_password": (
        "device_password",
        "devicePassword",
        "PATCH",
        "/nvr/device-password",
    ),
}


_SCALAR_TWIN_VALUE = "probe-scalar-twin-value"


def _scalar_twin_pairs() -> list[tuple[str, str]]:
    return sorted(("get_" + name.removeprefix("update_"), name) for name in _SCALAR_TWIN_WRITES)


async def _eligible_h_multi_page_lists_fully_drained(name):
    if name in MULTI_SOURCE_COMPOSITE:
        return False
    if name in NO_UPSTREAM:
        return False
    return True


_PAGING_PARAMS = ("offset", "nextToken", "page")


def _drained_paths(up: uh.FakeUpstream) -> set[str]:
    """Paths the tool read as >= 3 distinct pages of one query (re-polling is not paging).

    A cursor protocol's first page carries no cursor (Site Manager ``/v1/devices`` sends
    only ``pageSize``, then ``nextToken=p1``, ``p2``), so the cursorless request counts as
    one page of its query; re-polling the same request is still one page.
    """
    from urllib.parse import parse_qsl

    pages: dict[tuple[str, str], set[str]] = {}
    for s in up.served:
        if s.resolution:
            continue
        params = dict(parse_qsl(s.query))
        cursor = tuple(params.pop(p, "") for p in _PAGING_PARAMS)
        rest = "&".join(f"{k}={v}" for k, v in sorted(params.items()))
        pages.setdefault((s.path, rest), set()).add("|".join(cursor))
    return {path for (path, _rest), cur in pages.items() if len(cur) >= 3}


_UNAMBIGUOUS = "unambiguously"


_EA_SITE_ID: str = uh.recorded("site_manager/v1_sites.json")["body"]["data"][0]["siteId"]


async def _call_capped(monkeypatch, name: str, make_up, env: dict[str, str]):
    """Call ``name`` with a capped list; a name refused as ambiguous-under-cap is retried
    with the exact ids (console id; console-site UUID, else the Site Manager siteId).

    Returns ``(result, upstream)``. The refusal itself must come before any write.
    """
    up = make_up()
    try:
        return await _call(monkeypatch, name, up, env=env), up
    except ToolError as exc:
        if _UNAMBIGUOUS not in str(exc):
            raise
        assert "UNIFI_PAGINATE_MAX_PAGES" in str(exc), f"{name}: {exc}"
        assert not up.writes(), f"{name}: write sent before the ambiguous-name refusal"
        refusal = exc
    args = tool_args.generated_args(_lz_TOOLS()[name])
    if name == "fabric_connector_get":
        args["path"] = f"protect/api/cameras/{uh.ARG_ID}/enable-control"
    if "host" in args:
        args["host"] = uh.HOST_ID
    last: Exception = refusal
    for site_id in (uh.SITE_ID, _EA_SITE_ID) if "site" in args else (None,):
        if site_id is not None:
            args["site"] = site_id
        if name == "compare_site_performance":
            args["sites"] = [_EA_SITE_ID]
        up = make_up()
        try:
            return await _call(monkeypatch, name, up, args, env=env), up
        except ToolError as exc:
            last = exc
    raise last


SINGLE_DOCUMENT_READS = {
    "get_innerspace_project": "one GET of the InnerSpace project document",
    "get_innerspace_summary": "a summary computed from one GET of the project document",
    "list_innerspace_devices": "devices taken from one GET of the project document",
}


async def _eligible_h_page_cap_is_explicit(monkeypatch, name):
    if name in NO_UPSTREAM:
        return False
    probe = uh.FakeUpstream(mode="paged")
    await _call(monkeypatch, name, probe)
    if name in SINGLE_DOCUMENT_READS:
        reads = [s.path for s in probe.served if not s.resolution]
        assert not _drained_paths(probe), f"{name}: a single-document read drained pages"
        assert len(reads) == 1, f"{name}: expected one document request, sent {reads}"
        return True
    if not _drained_paths(probe):
        return False
    return True


SELECT_BY_ID = {
    "get_arm_profile": "arm_profile_id",
    "get_port_automation": "automation_id",
    "get_vpn_server": "server_id",
    "get_radius_profile": "profile_id",
    "get_wlan_group": "group_id",
    "get_client_link_diagnostics": "client_id",
    "get_setting": "setting_key",
    "get_device_port_state": "device_id",
    "get_device_stp_state": "device_id",
    "get_traffic_route": "route_id",
    "get_ap_group": "group_id",
}


async def _eligible_capped_lookup(monkeypatch, name):
    probe = uh.FakeUpstream(mode="paged")
    await _call(monkeypatch, name, probe)
    return bool(_drained_paths(probe))


ENUMERATING = {
    "list_hosts": "returns the console list itself",
    "list_sites": "returns the Site Manager site list itself",
    "list_all_sites_aggregated": "returns the Site Manager site list with health",
    "get_fleet_summary": "counts the drained console and site lists",
    "list_all_clients": "fans out over every site in the Site Manager site list",
    "search_across_sites": "searches every site in the Site Manager site list",
}


EXACT_ID_ON_CAPPED_LIST = {
    "get_site_health_summary": "resolves the siteId against the Site Manager site list",
    "get_site_inventory": "resolves the siteId against the Site Manager site list",
    "compare_site_performance": "resolves each siteId against the Site Manager site list",
}


async def _eligible_h_enumeration_cap_is_explicit(name):
    """Only the console / site enumeration lists are paged and capped: no tool - read or
    write - fails when given exact ids (the target is on the pages gathered), a name is
    refused as unresolvable-under-cap before any write, a write tool still
    reaches its write verb, and every enumerating tool flags its result."""
    if name in NO_UPSTREAM:
        return False
    return True


@functools.cache
def _lz__NAME_RESOLVING():
    return sorted(
        n for n, t in _lz_TOOLS().items() if {"host", "site"} & set(tool_args.generated_args(t))
    )


async def _eligible_h2_no_cache_mode_completes(monkeypatch, name):
    """With UNIFI_CACHE_TTL_SECONDS=0 every tool completes on complete lists: a fetched
    list is used directly, never re-read from a cache entry that has already expired."""
    if name in NO_UPSTREAM:
        return False
    up = uh.FakeUpstream()
    await _call(monkeypatch, name, up, env={"UNIFI_CACHE_TTL_SECONDS": "0"})
    if name in MULTI_SOURCE_COMPOSITE:
        return False
    return True


async def _eligible_h_short_pages_drain_to_total_count(name):
    """An upstream that serves fewer items than requested (clamped page size) while its
    totalCount says more must still be drained to totalCount, or flagged incomplete."""
    if name in NO_UPSTREAM or name in RAW_RELAY:
        return False
    return True


def _undrained_totals(up: uh.FakeUpstream) -> list[str]:
    """Integration lists whose served pages stopped short of their totalCount."""
    seen: dict[str, set[str]] = {}
    totals: dict[str, int] = {}
    for s in up.served:
        if s.resolution or not family_is_integration(s.path) or not isinstance(s.body, dict):
            continue
        if isinstance(s.body.get("totalCount"), int):
            totals[s.path] = s.body["totalCount"]
            seen.setdefault(s.path, set()).update(_probes(s.body))
    return [
        f"{path}: read {len(seen[path])} of {total} items"
        for path, total in totals.items()
        if len(seen[path]) < total
    ]


def family_is_integration(path: str) -> bool:
    return uh.family(path) == "integration"


async def _eligible_h_ignored_offset_never_silently_duplicates(name):
    """An upstream that ignores offset (always page one) must not loop forever or return
    duplicated pages as if complete: the result is an error or flagged incomplete."""
    if name in NO_UPSTREAM or name in RAW_RELAY:
        return False
    return True


async def _eligible_j_fan_out_completes_beyond_concurrency(name):
    """Every tool completes when it fans out to more consoles/sites (14) than
    UNIFI_MAX_CONCURRENCY (10): no nested gather/semaphore deadlock."""
    if name in NO_UPSTREAM:
        return False
    return True


def _two_key_hosts() -> dict[str, list[dict]]:
    beta = json.loads(json.dumps(uh.HOST_RECORD))
    beta["id"] = "0" * 54 + "FB0002:0000000002"
    beta["reportedState"] = dict(beta["reportedState"], hostname="beta-console", name="beta")
    return {"k-alpha": [uh.HOST_RECORD], "k-beta": [beta]}


_KEYS = [
    APIKeyConfig(key="k-alpha", label="alpha"),
    APIKeyConfig(key="k-beta", label="beta", is_org_key=True),
]


_KEY_IDS = ("k-alpha", "k-beta")


def _keys_used(name: str, up: uh.FakeUpstream) -> set[str]:
    """API keys the tool's own requests rode (registry resolution excluded, except for
    the tools whose result IS the resolution list, or whose only upstream requests are the
    host/site resolution)."""
    prim = PRIMARY_RESOLUTION.get(name)
    return {s.api_key for s in up.served if not s.resolution or (prim and s.path.endswith(prim))}


_MULTI_KEY_SEEN: dict[str, bool] = {}


async def _is_multi_key(name: str) -> bool:
    if name in NO_UPSTREAM:
        return False
    if name not in _MULTI_KEY_SEEN:
        from unifi_fabric import server as production_server  # never the discovery proxy

        up = uh.FakeUpstream(hosts_by_key=_two_key_hosts())
        mp = pytest.MonkeyPatch()
        previous = logging.root.manager.disable
        logging.disable(logging.CRITICAL)
        try:
            for k, v in tool_args.TOOL_ENV.get(name, {}).items():
                mp.setenv(k, v)
            uh.install(mp, up, keys=_KEYS)
            tool_args.prepare_upstream(name, up)
            args = sc.conformance_args(name)
            # Site names repeat under two keys. A canonical site ID selects
            # one owner without swallowing the ambiguous-name baseline error.
            if name in {
                "compare_site_performance",
                "get_site_health_summary",
                "get_site_inventory",
            }:
                host_id = uh.HOST_RECORD["id"]
                site_id = "aa" + host_id[-22:].replace(":", "0").lower().rjust(22, "0")
                args["sites" if name == "compare_site_performance" else "site"] = (
                    [site_id] if name == "compare_site_performance" else site_id
                )
            if name == "create_carrier_subscriber":
                args["key_label"] = "alpha"
            await production_server.mcp.call_tool(name, args)
        finally:
            mp.undo()
            logging.disable(previous)
        _MULTI_KEY_SEEN[name] = set(_KEY_IDS) <= _keys_used(name, up)
    return _MULTI_KEY_SEEN[name]


async def _is_aggregation(name: str) -> bool:
    return not _takes_object_id(name) and await _is_multi_key(name)


async def _is_owner_lookup(name: str) -> bool:
    return _takes_object_id(name) and await _is_multi_key(name)


def _multi_key_candidates() -> list[str]:
    return sorted(n for n in _lz_TOOLS() if n not in NO_UPSTREAM)


def _derive_multi_key_tools() -> list[str]:
    """The whole multi-key set (for the coverage assertions; built at execution)."""

    async def run_all() -> list[str]:
        return [n for n in _multi_key_candidates() if await _is_multi_key(n)]

    return _run_coroutine(run_all())


def _run_coroutine(coro: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        return pool.submit(asyncio.run, coro).result()


@functools.cache
def _lz_MULTI_KEY_TOOLS():
    return _derive_multi_key_tools()


def _takes_object_id(name: str) -> bool:
    return any(p.endswith("_id") for p in _lz_TOOLS()[name].parameters.get("required", []))


@functools.cache
def _lz_AGGREGATION_TOOLS():
    return sorted(n for n in _lz_MULTI_KEY_TOOLS() if not _takes_object_id(n))


@functools.cache
def _lz_OWNER_LOOKUP_TOOLS():
    return sorted(n for n in _lz_MULTI_KEY_TOOLS() if _takes_object_id(n))


def _key_contributed(name: str, key: str, payload: Any, up: uh.FakeUpstream) -> bool:
    """True if ``key``'s upstream data reaches the result."""
    if any(p.endswith(f"@{uh.key_probe_tag(key)}") for p in _probes(payload)):
        return True
    text = uh.all_strings(payload)
    prim = PRIMARY_RESOLUTION.get(name)
    for s in up.served:
        if s.api_key != key or not 200 <= s.status < 300 or isinstance(s.body, bytes | str):
            continue
        if s.resolution and not (prim and s.path.endswith(prim)):
            continue
        for rec in uh.upstream_records(s.body):
            for field in ("id", "siteId"):
                if isinstance(rec, dict) and isinstance(rec.get(field), str):
                    if f'"{rec[field]}"' in text:
                        return True
    if name == "get_fleet_summary":
        # A count rollup: the key answered its console list, and the rolled-up host count
        # is every distinct console every key served (a key whose consoles were dropped
        # would leave its own consoles uncounted; consoles shared by id count once).
        hosts = [
            s
            for s in up.served
            if s.path.endswith("/v1/hosts")
            and 200 <= s.status < 300
            and not isinstance(s.body, bytes | str)
        ]
        ids = {
            rec["id"]
            for s in hosts
            for rec in uh.upstream_records(s.body)
            if isinstance(rec, dict) and isinstance(rec.get("id"), str)
        }
        return (
            any(s.api_key == key for s in hosts)
            and isinstance(payload, dict)
            and payload.get("hosts") == len(ids)
        )
    return False


@functools.cache
def _lz_KEY_LABEL_TOOLS():
    return sorted(
        n for n, t in _lz_TOOLS().items() if "key_label" in (t.parameters.get("properties") or {})
    )


async def _eligible_i_capped_key_keeps_items_and_says_incomplete(monkeypatch, name):
    """Multi-key: a key whose drain stops at the opt-in cap keeps what it gathered and the
    result says incomplete (never an error, never dropped items)."""
    probe = uh.FakeUpstream(mode="paged", hosts_by_key=_two_key_hosts())
    await _call(monkeypatch, name, probe, keys=_KEYS)
    prim = PRIMARY_RESOLUTION.get(name)
    if not _drained_paths(probe) and (not prim):
        return False
    return True


def _assert_by_key_is_answering(name: str, payload: Any) -> None:
    """byKey carries exactly the answering keys' upstream envelopes: its keys are
    ``_key_labels`` (never a key that failed, a bad shape included)."""
    by_key = payload.get("byKey") if isinstance(payload, dict) else None
    if isinstance(by_key, dict):
        labels = payload.get("_key_labels")
        assert sorted(by_key) == sorted(labels or []), (
            f"{name}: byKey keys {sorted(by_key)} != _key_labels {labels}"
        )


def _key_error_text(entry: Any) -> str:
    """An ``errors`` entry as text: a string, or ``"<key>: <reason>"`` for a structured
    entry (search_across_sites: {key, siteId, scope, reason})."""
    if isinstance(entry, dict):
        return f"{entry.get('key')}: {entry.get('reason', '')}"
    return str(entry)


async def _eligible_i_by_key_kept_for_envelope_less_keys(monkeypatch, name):
    """``byKey == _key_labels`` also when a key's body carries nothing beside its
    records (no traceId / httpStatusCode): every answering key has a byKey entry (``{}``),
    in every tool that reports byKey at all."""
    normal = uh.result_payload(
        await _call(monkeypatch, name, uh.FakeUpstream(hosts_by_key=_two_key_hosts()), keys=_KEYS)
    )
    if not (isinstance(normal, dict) and "byKey" in normal):
        return False
    return True


async def _eligible_k_unexpected_shape_is_never_an_empty_result(name):
    if name in NO_UPSTREAM:
        return False
    return True


def _beta_owns_target() -> dict[str, list[dict]]:
    alpha_only = json.loads(json.dumps(uh.HOST_RECORD))
    alpha_only["id"] = "0" * 54 + "FA0077:0000000077"
    alpha_only["reportedState"] = dict(
        alpha_only["reportedState"], hostname="alpha-only", name="alpha-only"
    )
    return {"k-alpha": [alpha_only], "k-beta": [uh.HOST_RECORD]}


async def _eligible_m_repeated_page_guard(name):
    if name in NO_UPSTREAM or name in RAW_RELAY:
        return False
    return True


def _max_multiplicity(payload: Any) -> int:
    """The most times any one probe record appears within a single list of the payload."""
    worst = 0
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(value for key, value in node.items() if not key.startswith("_"))
        elif isinstance(node, list):
            counts: dict[str, int] = {}
            for item in node:
                if isinstance(item, dict) and isinstance(item.get("probe"), str):
                    counts[item["probe"]] = counts.get(item["probe"], 0) + 1
            worst = max([worst, *counts.values()])
            stack.extend(node)
    return worst


def _audit_lines(path) -> list[str]:
    return path.read_text().splitlines() if path.exists() else []


def _audits_path(line: str, path: str) -> bool:
    """``line`` audits ``path``: segment for segment, a segment holding a registered secret
    (a credential id, a share id the call bound) is written as the scrub mask ``***``."""
    m = re.search(r"\bpath=(\S+)", line)
    if m is None:
        return False
    audited, sent = m.group(1).split("/"), path.split("/")
    return len(audited) == len(sent) and all(
        a == b or a == "***" for a, b in zip(audited, sent, strict=True)
    )


async def _eligible_n_transport_error_names_method_and_path(name):

    if name in NO_UPSTREAM:
        return False
    return True


def _total_counts(obj: Any) -> list[Any]:
    out: list[Any] = []
    stack = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if "totalCount" in node:
                out.append(node["totalCount"])
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return out


async def _eligible_o_total_count_never_invented(name):
    if name in NO_UPSTREAM:
        return False
    return True


_REC_DEVICES = uh.recorded("network_integration/network_integration_v1_sites_ID_devices.json")


_REC_CLIENTS = uh.recorded("network_integration/network_integration_v1_sites_ID_clients.json")


SITE_COUNTING_TOOLS = ["search_across_sites", "list_all_clients"]


async def _eligible_r_one_keys_bad_shape_is_that_keys_error(monkeypatch, name):
    up = uh.FakeUpstream(hosts_by_key=_two_key_hosts(), junk_keys=frozenset({"k-beta"}))
    try:
        uh.result_payload(await _call(monkeypatch, name, up, keys=_KEYS))
    except ToolError as exc:
        pytest.fail(f"{name}: one key's bad shape failed the whole call: {exc}")
    if not any(s.api_key == "k-beta" and s.path in uh.JUNK_PATHS for s in up.served):
        return False
    return True


def _advertises_object(tool: Any) -> bool:
    schema = tool.output_schema
    return (
        isinstance(schema, dict)
        and schema.get("type") == "object"
        and not schema.get("x-fastmcp-wrap-result")
    )


async def _eligible_s_structured_output_valid_for_list_valued_upstream_bodies(name):
    """The harness serves the real list-valued shapes: Classic ``{meta, data: [...]}`` for
    reads AND writes, v2 bare arrays. A tool that advertises an object output schema must
    return an object (its structured content validates against that schema); it must
    never hand a list to FastMCP under a ``dict`` return type, which only surfaces AFTER
    a write has been applied (FastMCP: "structured_content must be a dict")."""
    if name in NO_UPSTREAM:
        return False
    return True


_LIST_DATA_WRITES = ("create_hotspot_operator", "update_hotspot_operator")


class _MetaProbeUpstream(uh.FakeUpstream):
    """Every Classic REST/stat answer carries a distinctive ``meta`` naming its path."""

    def _generic(self, req: Any) -> Any:
        body = super()._generic(req)
        if uh.family(req.url.path) == "classic" and isinstance(body, dict) and "meta" in body:
            body = {**body, "meta": {"rc": "ok", "msg": f"probe-meta {req.url.path}"}}
        return body


def _contains_value(node: Any, key: str, value: Any) -> bool:
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if cur.get(key) == value:
                return True
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return False


async def _eligible_t_no_classic_tool_drops_meta(name):
    """Envelope pass-through: every Classic REST tool and every
    stat read returns the controller's ``{"meta", "data"}`` body verbatim — selections narrow
    ``data``, projections carry ``meta`` — so the upstream ``meta`` of every Classic answer
    that is part of the result contract appears in the result unchanged."""
    if name in NO_UPSTREAM or name in DERIVED:
        return False
    return True


_SELECTORS: dict[str, tuple[str, str]] = {
    "get_vpn_server": ("server_id", "id"),
    "get_radius_profile": ("profile_id", "id"),
    "get_wlan_group": ("group_id", "_id"),
    "get_traffic_route": ("route_id", "_id"),
    "get_ap_group": ("group_id", "_id"),
    "get_client_link_diagnostics": ("client_id", "_id"),
    "get_device_port_state": ("device_id", "_id"),
    "get_device_stp_state": ("device_id", "_id"),
    "get_device": ("device_id", "id"),
    "allow_network_on_port_profile": ("network_id", "_id"),
    "exclude_network_on_port_profile": ("network_id", "_id"),
    # v2 device tags are resolved in the site's tag list before the write
    "update_device_tag": ("tag_id", "_id"),
    "delete_device_tag": ("tag_id", "_id"),
}


_UNKNOWN = {
    "id": "00000000-0000-4000-8000-0000000000ee",
    "hex": "0000000000000000000000ee",
    "mac": "02:00:5e:00:00:ee",
}


def _unknown_for(name: str, arg: str) -> str:
    if name in ("get_device", "get_client_link_diagnostics") or name.startswith("get_device_"):
        return _UNKNOWN["mac"]
    if name in ("get_wlan_group", "get_traffic_route", "get_ap_group"):
        return _UNKNOWN["hex"]
    return _UNKNOWN["id"]


_AREA_WRITE_OPT_OUTS = {
    family: switch.env
    for switch in _connector.switches.AREA_WRITE_SWITCHES
    for family in (switch.family, *switch.related_families)
}


_AREA_WRITE_OPT_OUTS["connector"] = "family:connector=deny"


FAMILY = families.build_family_index()


@functools.cache
def _lz_OPT_OUT_WRITE_TOOLS():
    return sorted(n for n in _lz_WRITE_TOOLS() if FAMILY.get(n) in _AREA_WRITE_OPT_OUTS)


W_BODIES = ("empty", "text", "true", "int", "list")


@functools.cache
def _lz_W_WRITE_TOOLS():
    return sorted(n for n in _lz_WRITE_TOOLS() if n not in NO_UPSTREAM)


@functools.cache
def _lz_W_READ_TOOLS():
    return sorted(n for n in _lz_READ_TOOLS() if n not in NO_UPSTREAM)


_INTERNAL_FAILURES = (AttributeError, TypeError, KeyError, IndexError)


def _internal_failure(exc: BaseException) -> str | None:
    """Why a ToolError is an internal failure rather than an actionable error, or None."""
    msg = str(exc)
    if "structured_content must be" in msg:
        return "FastMCP rejected the result type"
    # FastMCP chains the exception the tool raised as the ToolError's cause; an
    # actionable error the tool raised (even one translating a TypeError) is not it.
    cause = exc.__cause__
    if isinstance(cause, _INTERNAL_FAILURES):
        return f"{type(cause).__name__}: {cause}"
    for sig in ("object has no attribute", "is not subscriptable", "not iterable"):
        if sig in msg:
            return sig
    return None


def _body_returned(payload: Any, expected: Any) -> bool:
    # A None (empty-body) result of a pass-through tool is served as an explicit null
    # (``{"result": null}``), a list result in the {"result": [...]} envelope; an empty
    # MCP result (read back as []) is never accepted for an empty body.
    if payload == expected and expected is not None:
        return True
    if (
        isinstance(payload, dict)
        and "result" in payload
        and type(payload["result"]) is type(expected)
        and payload["result"] == expected
        and all(key == "result" or key.startswith("_") for key in payload)
    ):
        return True
    return isinstance(payload, dict) and any(
        k in payload and payload[k] == expected for k in ("response", "body")
    )


AFFIRMATIVE_CLASSIC_WRITES = frozenset(
    {
        "update_device_radio",
        "set_ap_outdoor_mode",
        "update_device_ip_settings",
        "set_device_led",
        "create_site_vpn",
        "delete_site_vpn",
        "control_site_vpn",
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
        "set_controller_system_parameter",
        "check_controller_firmware_update",
        "manage_firmware_cache",
    }
)


class _ProtocolWriteBodyUpstream(uh.FakeUpstream):
    """Supply affirmative envelopes only for writes whose protocol requires one."""

    affirmative_classic = True

    def __call__(self, req):
        response = super().__call__(req)
        if (
            self.affirmative_classic
            and uh.is_write_request(req.method, req.url.path, uh.request_json(req))
            and uh.family(req.url.path) == "classic"
        ):
            body = {"meta": {"rc": "ok"}, "data": self.served[-1].body}
            self.served[-1].body = body
            return httpx.Response(200, json=body)
        return response


AFFIRMATIVE_CLASSIC_WRITERS = frozenset(
    {"update_device_radio", "set_ap_outdoor_mode", "update_device_ip_settings", "set_device_led"}
    | {
        n
        for n, (source, _r, _w) in _network_mobile_wan.ROUTE_CHOICES.items()
        if source == "classic"
    }
)


_AFFIRMATIVE_CLASSIC_WRITERS = frozenset(
    {
        "bulk_update_objects",
        "clear_switch_counters",
        "clone_device_config",
        "disconnect_remote_vpn_user",
        "locate_switch_port",
        "manage_device_ssh_session",
        "recover_switch_port",
        "run_device_self_test",
        "set_device_alignment_mode",
        "set_device_rearrange_mode",
        "set_outlet_power",
        "set_priority_uplink",
        "unpair_building_bridge",
    }
)


_POISON_LABELS = (
    "nextToken",
    "totalCount",
    "total",
    "links",
    "links.next",
    "meta.nextCursor",
    "meta.hasMore",
)


_PYTHON_ERROR_SIGNATURES = (
    "object has no attribute",
    "is not subscriptable",
    "object is not iterable",
    "AttributeError",
    "TypeError",
    "KeyError",
    "IndexError",
)


def _invented_wraps(payload: Any, scalar: str) -> list[str]:
    hits: list[str] = []
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            hits.extend(k for k, v in node.items() if v == scalar and k not in {"body", "result"})
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return hits


async def _eligible_x_non_object_body_is_never_wrapped(name):
    if name in MULTI_SOURCE_COMPOSITE:
        return False
    if name in NO_UPSTREAM:
        return False
    return True


async def _eligible_y_cursor_cycle_and_missing_cursor_never_complete(name):
    if name in NO_UPSTREAM or name in RAW_RELAY:
        return False
    return True


def _probe_counts(payload: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            probe = node.get("probe")
            if isinstance(probe, str):
                counts[probe] = counts.get(probe, 0) + 1
            stack.extend(value for key, value in node.items() if not key.startswith("_"))
        elif isinstance(node, list):
            stack.extend(node)
    return counts


async def _eligible_z_multi_page_drain_returns_each_record_once(name):
    if name in NO_UPSTREAM or name in DERIVED:
        return False
    return True


_PINNED_PATH_ENUMS: dict[str, set[str]] = {"file_type": {"animations"}}


_AREA_C_FAMILIES = {"protect", "mobility", "carrier"}


@functools.cache
def _lz_AREA_C_WRITE_TOOLS():
    return sorted(n for n in _lz_WRITE_TOOLS() if FAMILY.get(n) in _AREA_C_FAMILIES)


_NO_OP_STATUSES = {"no_op", "noop"}


_STATUS_RE = re.compile(r'status:\s*"([a-z_]+)"')


_SENT_OPTIONALS: dict[str, dict[str, Any]] = {
    "suspend_carrier_subscriber": {"reason": "probe-reason"},
}


class _StatefulWriteUpstream(uh.FakeUpstream):
    """The fake upstream, plus the state changes the action endpoints document (the base
    harness reflects only request-body fields): suspend/resume set ``suspended`` (and
    ``suspendReason``), a host DELETE clears ``hostId``, and selecting an arm profile sets
    the NVR ``armMode``. The arm-profile list also carries the profile a changed
    ``arm_profile_id`` names (``_bump(ARG_ID)``), so selecting a different, existing
    profile is a real write and not an unknown-id refusal."""

    def __call__(self, req: Any) -> Any:
        resp = super().__call__(req)
        if not 200 <= resp.status_code < 300:
            return resp
        path = req.url.path
        if req.method == "GET" and path.endswith("/arm-profiles"):
            profiles = resp.json()
            if isinstance(profiles, list) and profiles and isinstance(profiles[0], dict):
                other = {**profiles[0], "id": _bump(uh.ARG_ID), "probe": "arm-profile-other"}
                return httpx.Response(200, json=[*profiles, other])
        if req.method == "GET" and path.endswith("/nvrs") and "armMode" in self.overlay:
            nvr = resp.json()
            if isinstance(nvr, dict):  # the NVR is one object, not a record list
                return httpx.Response(200, json={**nvr, "armMode": self.overlay["armMode"]})
        try:
            body = json.loads(req.content) if req.content else None
        except ValueError:
            body = None
        if req.method == "POST" and path.endswith("/suspend"):
            self.overlay["suspended"] = True
            if isinstance(body, dict) and "reason" in body:
                self.overlay["suspendReason"] = body["reason"]
        elif req.method == "POST" and path.endswith("/resume"):
            self.overlay["suspended"] = False
        elif req.method == "DELETE" and path.endswith("/host"):
            self.overlay["hostId"] = None
        elif req.method == "PATCH" and path.endswith("/arm-profiles/settings"):
            if isinstance(body, dict):
                self.overlay["armMode"] = {"armProfileId": body.get("armProfileId")}
        return resp


def _bump(value: Any) -> Any:
    if isinstance(value, str):
        if value == uh.ARG_ID:  # keep a valid id: another UUID
            return value[:-2] + "ab"
        return value + "2"
    if isinstance(value, bool):
        return not value
    if isinstance(value, int | float):
        return value + 1
    if isinstance(value, dict):
        # Identity keys address the object; they are no value to change (IDENTITY_FIELDS).
        return {k: v if k in IDENTITY_FIELDS else _bump(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_bump(v) for v in value]
    return value


def _sent_leaves(sent: Any) -> list[Any]:
    out: list[Any] = []
    stack = [sent]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
        else:
            out.append(node)
    return out


def _changed_args(args: dict[str, Any], write: Any) -> dict[str, Any]:
    """``args`` with every argument whose value the write sent in its BODY bumped."""
    leaves = _sent_leaves(write.sent_json)
    out = dict(args)
    for pname, value in args.items():
        if pname in {"host", "site", "key_label", "confirm"}:
            continue
        values = _sent_leaves(value) if isinstance(value, dict | list) else [value]
        if values and all(v in leaves for v in values):
            out[pname] = _bump(value)
    return out


async def _write_sequence(monkeypatch, name: str) -> dict[str, Any]:
    """Call 1 applies the write; call 2 repeats it (the change is now applied); call 3
    sends a different value for every sent body field.

    The sequence needs an upstream whose reads reflect the writes: a replayed capture is
    the same body on every read, so the change is never seen as applied. The records are
    therefore generated (the harness overlays each written field on them)."""
    up = _StatefulWriteUpstream(replay_recordings=False)
    for k, v in tool_args.TOOL_ENV.get(name, {}).items():
        monkeypatch.setenv(k, v)
    uh.install(monkeypatch, up)
    args = {**tool_args.generated_args(_lz_TOOLS()[name]), **_SENT_OPTIONALS.get(name, {})}

    async def run(call_args: dict[str, Any]) -> tuple[Any, int]:
        before = len(up.writes())
        payload = uh.result_payload(await server.mcp.call_tool(name, call_args))
        return payload, len(up.writes()) - before

    first, first_writes = await run(args)
    try:
        second, second_writes = await run(args)
    except ToolError as exc:
        # Repeating an applied delete whose record the upstream no longer lists (the
        # harness models delete_protect_backup's read-back: the backup is gone) is a
        # registered lookup miss before any write, never a status to compare.
        refusal = refusals.classify(str(exc).split(": ", 1)[-1])
        if not (_is_delete_tool(name) and refusal and refusal.id == "lookup-miss"):
            raise
        second, second_writes = {"error": str(exc)}, 0
    first_write = up.writes()[0] if first_writes else None
    changed = _changed_args(args, first_write) if first_write is not None else args
    third: Any = None
    third_writes = 0
    if changed != args:
        try:
            third, third_writes = await run(changed)
        except ToolError as exc:  # a changed value the tool rejects is not a no-op
            third = {"error": str(exc)}
    return {
        "results": [first, second, third],
        "writes": [first_writes, second_writes, third_writes],
        "changed": changed != args,
        # A ``status`` field of an upstream body: returned verbatim it is upstream data,
        # not a tool-owned status label (accept_ironclad_terms sends and echoes one).
        "upstream_statuses": {
            served.body["status"]
            for served in up.served
            if isinstance(served.body, dict) and isinstance(served.body.get("status"), str)
        },
    }


def _status(payload: Any) -> Any:
    return payload.get("status") if isinstance(payload, dict) else None


@functools.cache
def _lz_NO_OP_CAPABLE_TOOLS():
    return sorted(
        n
        for n in _lz_AREA_C_WRITE_TOOLS()
        if set(_STATUS_RE.findall(_lz_TOOLS()[n].description or "")) & _NO_OP_STATUSES
    )


_BODYLESS_NO_OP = {
    "detach_carrier_subscriber_host": "DELETE .../host carries no body",
    "resume_carrier_subscriber": "POST .../resume carries no body",
}


_AREA_C_READ_FAMILIES = _AREA_C_FAMILIES | {"innerspace"}


@functools.cache
def _lz_AREA_C_READ_TOOLS():
    return sorted(n for n in _lz_READ_TOOLS() if FAMILY.get(n) in _AREA_C_READ_FAMILIES)


def _reported_totals(up: uh.FakeUpstream) -> set[int]:
    totals: set[int] = set()
    for s in up.served:
        if s.resolution or not 200 <= s.status < 300 or not isinstance(s.body, dict):
            continue
        for k in ("total", "totalCount"):
            v = s.body.get(k)
            if isinstance(v, int) and not isinstance(v, bool):
                totals.add(v)
    return totals


def _result_totals(payload: Any) -> set[Any]:
    found: set[Any] = set()
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            found.update(node[k] for k in ("total", "totalCount") if k in node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


async def _eligible_c6_upstream_total_survives_a_drain(name):
    if name in DERIVED or name in SELECT:
        return False
    return True


class _IdlessRecordUpstream(uh.FakeUpstream):
    """Every Protect list answer carries one extra record with no ``id``."""

    def _generic(self, req: Any) -> Any:
        body = super()._generic(req)
        if req.method == "GET" and isinstance(body, list) and "/proxy/protect/" in req.url.path:
            body = [*body, {"name": f"idless-probe {req.url.path}"}]
        return body


@functools.cache
def _lz_PROTECT_COLLECTORS():
    return sorted(
        n for n in _lz_READ_TOOLS() if FAMILY.get(n) == "protect" and n.startswith("collect_")
    )


@functools.cache
def _lz_KEY_ROUTED_WRITE_TOOLS():
    return sorted(set(_lz_AREA_C_WRITE_TOOLS()) & set(_lz_KEY_LABEL_TOOLS()))


_PROBE_QS = "zzq?x=1"


def _spec_operation(method: str, path: str) -> tuple[Any, str, dict[str, Any]] | None:
    """(spec, template, operation) of the published operation a request targets."""
    fam, inner = sc.route(path)
    if fam.startswith("unspecced:") or fam == "unknown":
        return None
    candidates = [sc.specs()[s] for s in sc.DIRECT_SPECS] if fam == "direct" else [sc.specs()[fam]]
    for spec in candidates:
        hit = sc._match(spec, inner)
        if hit:
            op = spec.doc["paths"][hit[0]].get(method.lower())
            if op is not None:
                return spec, hit[0], op
    return None


def _schema_props(spec: Any, node: Any, seen: set[str] | None = None) -> set[str]:
    """Top-level property names a request schema accepts (every allOf/oneOf/anyOf branch
    and every discriminator variant)."""
    seen = set() if seen is None else seen
    out: set[str] = set()
    if not isinstance(node, dict):
        return out
    ref = node.get("$ref")
    if ref:
        if ref in seen:
            return out
        seen.add(ref)
        target, _ = sc._resolve(spec, node)
        return _schema_props(spec, target, seen)
    out |= set(node.get("properties") or {})
    for key in ("allOf", "oneOf", "anyOf"):
        for branch in node.get(key) or []:
            out |= _schema_props(spec, branch, seen)
    mapping = (node.get("discriminator") or {}).get("mapping") or {}
    for target in mapping.values():
        out |= _schema_props(spec, {"$ref": target}, seen)
    return out


def _request_body_props(spec: Any, op: dict[str, Any]) -> set[str]:
    body = op.get("requestBody")
    if not body:
        return set()
    body, _ = sc._resolve(spec, body)
    schema = ((body.get("content") or {}).get("application/json") or {}).get("schema")
    return _schema_props(spec, schema)


def _query_params(spec: Any, template: str, op: dict[str, Any]) -> dict[str, bool]:
    """{name: required} of an operation's query parameters."""
    item = spec.doc["paths"][template]
    out: dict[str, bool] = {}
    for raw in [*item.get("parameters", []), *op.get("parameters", [])]:
        p, _ = sc._resolve(spec, raw)
        if p.get("in") == "query":
            out[p["name"]] = bool(p.get("required"))
    return out


def _object_params(name: str) -> list[str]:
    props = (_lz_TOOLS()[name].parameters or {}).get("properties") or {}
    proofs = tool_args.STATE_PROOF_ARGS.get(name, frozenset())
    return [p for p, s in props.items() if p not in proofs and sc._is_object_param(s)]


def _write_bodies(up: uh.FakeUpstream) -> list[Any]:
    return [s.sent_json for s in up.writes() if s.sent_json is not None]


def _all_keys(node: Any) -> dict[str, list[Any]]:
    out: dict[str, list[Any]] = {}
    for obj in _nested_objects(node):
        for k, v in obj.items():
            out.setdefault(k, []).append(v)
    return out


_COLLIDING = ("site", "host", "client", "registry", "key")


_NOT_FREE_FORM_BODY = {
    "update_device_radio": "radios is an enum-band-keyed RadioChanges map, not free-form body",
    "update_device_ip_settings": "config_network is a closed DeviceNetworkConfig, not free-form",
    "bulk_delete_hotspot_vouchers": "filter_params is the DELETE query string, not a body",
    "get_unifi_placement_snapshot": "a read; its object argument selects snapshot sources",
}


@functools.cache
def _lz_FREE_FORM_WRITE_TOOLS():
    return sorted(
        n for n in _lz_WRITE_TOOLS() if _object_params(n) and n not in _NOT_FREE_FORM_BODY
    )


async def _eligible_bb_body_keys_named_like_parameters_are_sent(name):
    args = sc.conformance_args(name)
    injected = [p for p in _object_params(name) if isinstance(args.get(p), dict)]
    if not injected:
        return False
    return True


def _specced_body_writes() -> list[str]:
    out = []
    for name in _lz_WRITE_TOOLS():
        if not _object_params(name) or name in _NOT_FREE_FORM_BODY:
            continue
        out.append(name)
    return sorted(out)


_NOT_PASS_THROUGH_BODY = {
    "delete_qos_rule": "the object argument is a list of rule ids, not a body object",
    "reorder_qos_rules": "the object argument is an ordered list of rule ids, not a body object",
    "enroll_doorbell_credential": "fields applies only to step assign and is refused for enroll",
    "get_multicast_insights": "query_params is the query string of a POST with no body",
}


async def _eligible_bc_write_forwards_every_field_its_spec_schema_accepts(monkeypatch, name):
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
            return False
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
            return False
        for param in injected:
            args[param] = {**args[param], **probes}
    return True


def _write_query_targets_of(name: str, requests: list) -> list[tuple[str, dict[str, bool]]]:
    out: list[tuple[str, dict[str, bool]]] = []
    if name in RAW_RELAY:
        return out
    for req in requests:
        if not read_only.is_write_request(req.method, req.path, uh.request_json(req)):
            continue
        hit = _spec_operation(req.method, req.path)
        if hit is None:
            continue
        spec, template, op = hit
        qp = _query_params(spec, template, op)
        if qp:
            out.append((template, qp))
    return out


def _write_query_targets() -> dict[str, list[tuple[str, dict[str, bool]]]]:
    out: dict[str, list[tuple[str, dict[str, bool]]]] = {}
    for name, requests in sc.captured_all().items():
        targets = _write_query_targets_of(name, requests)
        if targets:
            out[name] = targets
    return out


async def _captured(name: str) -> list:
    """The requests ``name`` sends with valid arguments (``sc.captured``), at EXECUTION.

    ``sc.capture`` runs its own event loop, so an async test reaches it via a thread."""
    return await asyncio.to_thread(sc.captured, name)


async def _write_query_targets_for(name: str) -> list[tuple[str, dict[str, bool]]]:
    """One tool's write query targets, captured at execution (never at collection)."""
    return _write_query_targets_of(name, await _captured(name))


@functools.cache
def _lz_WRITE_QUERY_TARGETS():
    return _write_query_targets()


def _snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


_DRAINED_PAGING = {"offset", "limit", "nextToken", "pageSize", "cursor"}


_QUERY_ARG_ALIASES = {
    ("list_devices", "hostIds[]"): "host",  # a console name/id, resolved to hostIds[]
    ("get_latest_firmware_versions", "hostIds[]"): "host",  # resolved like list_devices
    ("get_site_inventory", "/v1/sites/{siteId}/devices", "filter"): "device_filter",
    ("get_site_inventory", "/v1/sites/{siteId}/clients", "filter"): "client_filter",
}


_RESOLVED_ALIASES = {
    ("list_devices", "hostIds[]"),
    ("get_latest_firmware_versions", "hostIds[]"),
}


def _query_enums(spec: Any, template: str, op: dict[str, Any]) -> dict[str, list[Any]]:
    """{name: enum} of an operation's enum-constrained query parameters."""
    item = spec.doc["paths"][template]
    out: dict[str, list[Any]] = {}
    for raw in [*item.get("parameters", []), *op.get("parameters", [])]:
        p, _ = sc._resolve(spec, raw)
        schema, _ = sc._resolve(spec, p.get("schema") or {})
        if p.get("in") == "query" and schema.get("enum"):
            out[p["name"]] = list(schema["enum"])
    return out


def _read_query_targets_of(name: str, requests: list) -> list[tuple[str, dict[str, bool]]]:
    out: list[tuple[str, dict[str, bool]]] = []
    if name in RAW_RELAY or name in DERIVED or name in SELECT:
        return out
    for req in requests:
        if req.resolution or read_only.is_write_request(req.method, req.path, uh.request_json(req)):
            continue
        # A write tool may enumerate connected clients, or read the InnerSpace project
        # (its plans), solely to resolve its target (d3d68be0: plan writes resolve the
        # plan in the project first); that internal selection is not an exposed optional
        # query surface (the project read's mode only shapes device heights).
        if name in _lz_WRITE_TOOLS() and (
            req.path.endswith("/clients")
            or ("/innerspace/" in req.path and req.path.endswith("/project"))
        ):
            continue
        hit = _spec_operation(req.method, req.path)
        if hit is None:
            continue
        spec, template, op = hit
        qp = {
            q: r for q, r in _query_params(spec, template, op).items() if q not in _DRAINED_PAGING
        }
        if qp and (template, qp) not in out:
            out.append((template, qp))
            READ_QUERY_ENUMS[(name, template)] = _query_enums(spec, template, op)
    return out


def _read_query_targets() -> dict[str, list[tuple[str, dict[str, bool]]]]:
    out: dict[str, list[tuple[str, dict[str, bool]]]] = {}
    for name, requests in sc.captured_all().items():
        targets = _read_query_targets_of(name, requests)
        if targets:
            out[name] = targets
    return out


async def _read_query_targets_for(name: str) -> list[tuple[str, dict[str, bool]]]:
    return _read_query_targets_of(name, await _captured(name))


READ_QUERY_ENUMS: dict[tuple[str, str], dict[str, list[Any]]] = {}


@functools.cache
def _lz_READ_QUERY_TARGETS():
    return _read_query_targets()


def _query_arg(name: str, template: str, qname: str, props: dict[str, Any]) -> str:
    alias = _QUERY_ARG_ALIASES.get((name, template, qname)) or _QUERY_ARG_ALIASES.get((name, qname))
    if alias:
        return alias
    bare = qname.removesuffix("[]")
    return bare if bare in props else _snake(bare)


_ID_PROBE = "3fa85f64-5717-4562-b3fc-0000000b0d01"


def _probe(schema: dict[str, Any], arg: str = "") -> tuple[Any, str]:
    """(argument value, the query value it must arrive as) for a tool argument schema."""
    types = {schema.get("type")} | {a.get("type") for a in schema.get("anyOf") or []}
    if arg.endswith(("_id", "_ids")) and types & {"string", "array"}:
        return ([_ID_PROBE], _ID_PROBE) if "array" in types else (_ID_PROBE, _ID_PROBE)
    if "boolean" in types:
        return True, "true"
    if "array" in types:
        return ["probe-query-value"], "probe-query-value"
    if "integer" in types:
        return 7, "7"
    return "probe-query-value", "probe-query-value"


def _sent_values(up: uh.FakeUpstream, template: str, qname: str) -> list[str]:
    from urllib.parse import parse_qs

    out: list[str] = []
    for served in up.served:
        if served.resolution:
            continue
        hit = _spec_operation(served.method, served.path)
        if hit is None or hit[1] != template:
            continue
        out.extend(parse_qs(served.query, keep_blank_values=True).get(qname, []))
    return out


PAGING_FAMILIES: dict[frozenset[str], dict[str, tuple[Any, str, str]]] = {
    frozenset({"offset", "limit"}): {"limit": (3, "limit", "3"), "offset": (7, "offset", "7")},
    frozenset({"limit", "cursor"}): {
        "limit": (3, "limit", "3"),
        "cursor": ("probe-cursor", "cursor", "probe-cursor"),
    },
    frozenset({"pageSize", "nextToken"}): {
        "page_size": (3, "pageSize", "3"),
        "page_token": ("probe-token", "nextToken", "probe-token"),
    },
}


_PAGING_EXEMPT = {
    "list_all_clients": "fans out over every site of every console; a caller page of one "
    "site's list is not a page of the merged result",
    "list_all_devices": "a fleet view flattened across every key and console; one page of one "
    "key's /v1/devices is list_devices (page_token / page_size)",
}


_OWN_RESOLUTION_LIST = {"list_hosts": "/v1/hosts", "list_sites": "/v1/sites"}


def _paging_target_of(name: str, requests: list) -> tuple[str, frozenset[str]] | None:
    if not name.startswith("list_") or name in RAW_RELAY or name in DERIVED:
        return None
    for req in requests:
        own = _OWN_RESOLUTION_LIST.get(name) == req.path
        if (req.resolution and not own) or read_only.is_write_request(
            req.method, req.path, uh.request_json(req)
        ):
            continue
        hit = _spec_operation(req.method, req.path)
        if hit is None:
            continue
        spec, template, op = hit
        published = set(_query_params(spec, template, op))
        for family in PAGING_FAMILIES:
            if family <= published:
                return (template, family)
    return None


def _paging_targets() -> dict[str, tuple[str, frozenset[str]]]:
    out: dict[str, tuple[str, frozenset[str]]] = {}
    for name, requests in sc.captured_all().items():
        target = _paging_target_of(name, requests)
        if target is not None:
            out[name] = target
    return out


async def _paging_target_for(name: str) -> tuple[str, frozenset[str]] | None:
    return _paging_target_of(name, await _captured(name))


@functools.cache
def _lz_PAGING_TARGETS():
    return _paging_targets()


def _pages(up: uh.FakeUpstream, template: str) -> list[Any]:
    """The requests to ``template`` (a list route is never another tool's resolution)."""
    return [
        s for s in up.served if (hit := _spec_operation(s.method, s.path)) and hit[1] == template
    ]


def _page_values(up: uh.FakeUpstream, template: str, qname: str) -> list[str]:
    from urllib.parse import parse_qs

    return [
        v
        for s in _pages(up, template)
        for v in parse_qs(s.query, keep_blank_values=True).get(qname, [])
    ]


def _path_string_args(name: str, up: uh.FakeUpstream, args: dict[str, Any]) -> list[str]:
    props = (_lz_TOOLS()[name].parameters or {}).get("properties") or {}
    paths = [s.path for s in up.served if not s.resolution]
    out = []
    for arg, value in args.items():
        if arg in ("host", "site") or not isinstance(value, str) or len(value) < 6:
            continue
        if (props.get(arg) or {}).get("type") != "string":
            continue
        if any(value in p for p in paths):
            out.append(arg)
    return out


async def _eligible_be_path_arguments_reject_query_and_path_characters(name):
    if name in NO_UPSTREAM:
        return False
    return True


def _optional_array_args(name: str) -> list[str]:
    schema = _lz_TOOLS()[name].parameters or {}
    required = set(schema.get("required") or [])
    out = []
    for arg, spec in (schema.get("properties") or {}).items():
        types = {spec.get("type")} | {s.get("type") for s in spec.get("anyOf", [])}
        if "array" in types and arg not in required:
            out.append(arg)
    return out


_ARRAY_UNION = {
    "query_isp_metrics": "the body sites list is `sites` plus the host+site entry the caller "
    "also passed (documented: scope by sites, or host+site)",
}


@functools.cache
def _lz_ARRAY_ARG_TOOLS():
    return sorted(n for n in _lz_TOOLS() if _optional_array_args(n) and n not in _ARRAY_UNION)


_BG_PROBE = "probe-bg-item"


_HANDOFF = re.compile(r"[Gg]et (?:it|them|one|ids?) from `?([a-z_]+)`? \(([A-Za-z_]*)\[\]\.")


def _handoffs() -> list[tuple[str, str, str]]:
    out = []
    for where, text in _all_descriptions():
        for m in _HANDOFF.finditer(text):
            if m.group(1) in _lz_TOOLS() and _is_read(_lz_TOOLS()[m.group(1)]):
                out.append((where, m.group(1), m.group(2)))
    return sorted(set(out))


@functools.cache
def _lz_HANDOFFS():
    return _handoffs()


_ANY_HANDOFF = re.compile(r"[Gg]et (?:it|them|one|ids?) from `?([a-z_]+)`?(\s*\()?")


def _drained_totals(up: uh.FakeUpstream) -> set[Any]:
    out = set()
    for s in up.served:
        if s.resolution or not isinstance(s.body, dict):
            continue
        if "totalCount" in s.body and isinstance(s.body.get("data"), list):
            out.add(s.body["totalCount"])
    return out


async def _eligible_bi_offset_drains_return_the_upstream_total(monkeypatch, name):
    if name in NO_UPSTREAM or name in DERIVED or (name in SELECT and name != "list_wan_interfaces"):
        return False
    if name in RAW_RELAY or name in ENUMERATING:
        return False
    up = uh.FakeUpstream(mode="paged")
    try:
        uh.result_payload(await _call(monkeypatch, name, up))
    except ToolError:
        raise AssertionError("unexpected baseline call error") from None
    totals = _drained_totals(up)
    if not totals:
        return False
    return True


_LITERAL = re.compile(r"\{['\"](\w+)['\"]:\s*['\"]([\w-]+)['\"]")


def _enum_values(spec: Any, node: Any, prop: str, seen: set[str] | None = None) -> set[str]:
    seen = set() if seen is None else seen
    out: set[str] = set()
    if not isinstance(node, dict):
        return out
    if node.get("$ref"):
        if node["$ref"] in seen:
            return out
        seen.add(node["$ref"])
        return _enum_values(spec, sc._resolve(spec, node)[0], prop, seen)
    disc = node.get("discriminator") or {}
    if disc.get("propertyName") == prop:
        out |= set(disc.get("mapping") or {})
    p = (node.get("properties") or {}).get(prop)
    if isinstance(p, dict):
        p = sc._resolve(spec, p)[0]
        out |= set(p.get("enum") or [])
    for key in ("allOf", "oneOf", "anyOf"):
        for branch in node.get(key) or []:
            out |= _enum_values(spec, branch, prop, seen)
    return out


_FILTER_EXAMPLE = re.compile(r"\b[\w.]+\.(?:eq|ne|like|in|notIn)\(([^)]*)\)")


_NO_DRY_RUN_CLAIM = re.compile(r"no\s+dry-run", re.IGNORECASE)


def _dry_run_previews(obj: Any) -> list[dict]:
    return [n for n in _nested_objects(obj) if is_dry_run_preview(n)]


def _preview_param_sets(payload: Any) -> list[tuple[tuple[str, str], ...]]:
    """Each dry-run preview's ``params`` as a sorted tuple of encoded query pairs."""
    out = []
    for node in _dry_run_previews(payload):
        params = node["preview"].get("params")
        out.append(tuple(sorted(httpx.QueryParams(params or {}).multi_items())))
    return out


def _completed_write_claims(payload: Any) -> list[str]:
    """Keys in a dry-run result that claim a write happened (none may appear)."""
    claims = [f"deleted={n['deleted']!r}" for n in _nested_objects(payload) if n.get("deleted")]
    if isinstance(payload, dict):
        if "forgotten" in payload:
            claims.append(f"forgotten={payload['forgotten']!r}")
        # Any status but "dry_run" (an HTTP code such as 200 included) claims an outcome
        # the upstream never returned: nothing was sent.
        status = payload.get("status")
        if status is not None and status != "dry_run":
            claims.append(f"status={status!r}")
    return claims


@functools.cache
def _lz_DELETE_TOOLS():
    return sorted(
        n
        for n in _lz_WRITE_TOOLS()
        if n.startswith(("delete_", "bulk_delete_")) and n not in RAW_RELAY
    )


def _is_delete_preview(
    preview: dict[str, Any], name: str = "delete_radius_account", up: uh.FakeUpstream | None = None
) -> bool:
    """Resolving deletes are checked against their own method, collection and body."""
    if name in _RESOLVING_WRITES:
        write = uh.Served(
            preview["method"],
            str(preview.get("path") or ""),
            200,
            None,
            False,
            sent_json=preview.get("body"),
        )
        addressed = _bl_addressed_ids(write, name)
        if up is None:
            return bool(addressed)
        arg, purpose, _foreign = _RESOLVING_WRITES[name]
        wanted = tool_args.generated_args(_lz_TOOLS()[name])[arg]
        matches = [
            record
            for record in _bl_records(up, name, purpose)
            if any(
                str(record.get(field, "")).casefold() == str(wanted).casefold()
                for field in ("_id", "id", "external_id", "name")
            )
        ]
        return len(matches) == 1 and addressed == [matches[0]["_id"]]

    contract = _aa_extra_contracts()[name]
    path, arg, listed, id_field = contract
    shape = _AA_DELETE_SHAPES.get(name, {})
    args = tool_args.generated_args(_lz_TOOLS()[name])
    wanted: Any = None
    if arg is not None:
        wanted = args[arg]
        if up is not None and listed is not None:
            listed_path = _aa_fill(listed, args)
            records = [
                record
                for served in up.served
                if served.method == "GET"
                and served.path == listed_path
                and 200 <= served.status < 300
                for record in uh.upstream_records(served.body)
                if isinstance(record, dict)
                and any(
                    str(record.get(field, "")).casefold() == str(wanted).casefold()
                    for field in (id_field, "id", "external_id", "name")
                )
            ]
            if len(records) != 1:
                return False
            wanted = records[0][id_field]
        path = path.replace("{id}", str(wanted))
        if name == "delete_bgp_config" and up is not None:
            singleton = _aa_fill(listed.removesuffix("/all"), args)
            singleton_rows = [
                row
                for served in up.served
                if served.method == "GET"
                and served.path == singleton
                and 200 <= served.status < 300
                for row in uh.upstream_records(served.body)
                if isinstance(row, dict)
                and any(
                    str(row.get(field, "")).casefold() == str(wanted).casefold()
                    for field in ("_id", "id")
                )
            ]
            if singleton_rows:
                path = singleton
    path = _aa_fill(path, args)
    params = None
    if name == "bulk_delete_hotspot_vouchers":
        params = args.get("filter_params")
    elif name == "delete_rtsps_stream":
        params = {"qualities": args["qualities"]}
    elif name in {"delete_network", "delete_wifi_broadcast"} and args.get("force") is not None:
        params = {"force": str(args["force"]).lower()}
    elif "params" in shape:
        params = shape["params"](args)
    expected_body = shape["body"](args, wanted) if "body" in shape else None
    return (
        preview["method"] == shape.get("method", "DELETE")
        and preview.get("path") == path
        and preview.get("body") == expected_body
        and sorted(httpx.QueryParams(preview.get("params") or {}).multi_items())
        == sorted(httpx.QueryParams(params or {}).multi_items())
    )


def _aa_fill(template: str, args: dict[str, Any]) -> str:
    """``template`` with each ``{argument}`` replaced by the generated argument's value."""
    for key, value in args.items():
        if isinstance(value, str | int) and not isinstance(value, bool):
            template = template.replace("{" + key + "}", str(value))
    return template


_AA_DELETE_SHAPES: dict[str, dict[str, Any]] = {
    # protect_camera_recording.delete_recordings: DELETE /video?camera&start&end, the
    # epoch SECONDS arguments sent as milliseconds (_epoch_ms).
    "delete_recordings": {
        "params": lambda a: {
            "camera": a["camera_id"],
            "start": int(a["start"]) * 1000,
            "end": int(a["end"]) * 1000,
        }
    },
    # protect_ptz_doorbell.delete_camera_shortcut: DELETE .../shortcuts?shortcutIds=...
    "delete_camera_shortcut": {"params": lambda a: {"shortcutIds": a["shortcut_ids"]}},
    # protect_users_assets.delete_protect_file: always sends ignoreFileExtension.
    "delete_protect_file": {
        "params": lambda a: {"ignoreFileExtension": a.get("ignore_file_extension", False)}
    },
    # Classic POST commands (no HTTP DELETE exists for them in the Network inventory).
    "delete_controller_backup": {
        "method": "POST",
        "body": lambda a, w: {"cmd": "delete-backup", "filename": a["filename"]},
    },
    "delete_site": {
        "method": "POST",
        "body": lambda a, w: {"cmd": "delete-site", "site": w},
    },
    "delete_site_vpn": {
        "method": "POST",
        "body": lambda a, w: {"cmd": "delete-site-vpn", "name": a["name"], "site": a["vpn_site"]},
    },
    # delete_ips_suppression: PUTs the setting's suppression object without the removed entry
    # (the harness IPS setting holds one global suppression of signature 1, gid 1).
    "delete_ips_suppression": {
        "method": "PUT",
        "body": lambda a, w: {"suppression": {"alerts": [], "whitelist": []}},
    },
    # v2 batch routes: the web app deletes with POST and a body of ids.
    "delete_qos_rule": {"method": "POST", "body": lambda a, w: a["body"]},
    "delete_wireguard_users": {"method": "POST", "body": lambda a, w: a["users"]},
}


def _aa_extra_contracts() -> dict[str, tuple[str, str | None, str | None, str]]:
    prefix = f"/v1/connector/consoles/{uh.HOST_ID}/proxy/network"
    integration = prefix + f"/integration/v1/sites/{uh.SITE_ID}"
    classic = prefix + "/api/s/default/rest"
    v2 = prefix + "/v2/api/site/default"
    protect = f"/v1/connector/consoles/{uh.HOST_ID}/proxy/protect/integration/v1"
    root = f"/v1/connector/consoles/{uh.HOST_ID}/proxy"
    protect_api = root + "/protect/api"
    innerspace_api = root + "/innerspace/api"
    classic_api = prefix + "/api/s/default"
    return {
        "bulk_delete_hotspot_vouchers": (integration + "/hotspot/vouchers", None, None, "id"),
        "delete_acl_rule": (integration + "/acl-rules/{id}", "rule_id", None, "id"),
        "delete_external_arm_profile": (
            protect + "/external/arm-profiles/{id}",
            "arm_profile_id",
            None,
            "id",
        ),
        "delete_arm_profile": (
            protect + "/arm-profiles/{id}",
            "arm_profile_id",
            protect + "/arm-profiles",
            "id",
        ),
        "delete_dns_policy": (integration + "/dns/policies/{id}", "policy_id", None, "id"),
        "delete_firewall_policy": (
            integration + "/firewall/policies/{id}",
            "policy_id",
            None,
            "id",
        ),
        "delete_firewall_zone_proxy": (integration + "/firewall/zones/{id}", "zone_id", None, "id"),
        "delete_hotspot_operator": (
            classic + "/hotspotop/{id}",
            "operator_id",
            classic + "/hotspotop",
            "_id",
        ),
        "delete_hotspot_voucher": (
            integration + "/hotspot/vouchers/{id}",
            "voucher_id",
            None,
            "id",
        ),
        "delete_network": (integration + "/networks/{id}", "network_id", None, "id"),
        "delete_port_forward": (
            classic + "/portforward/{id}",
            "forward_id",
            classic + "/portforward",
            "_id",
        ),
        "delete_rtsps_stream": (protect + "/cameras/{id}/rtsps-stream", "camera_id", None, "id"),
        "delete_scheduled_task": (
            classic + "/scheduletask/{id}",
            "task_id",
            classic + "/scheduletask",
            "_id",
        ),
        "delete_traffic_matching_list": (
            integration + "/traffic-matching-lists/{id}",
            "list_id",
            None,
            "id",
        ),
        "delete_traffic_route": (
            v2 + "/trafficroutes/{id}",
            "route_id",
            v2 + "/trafficroutes",
            "_id",
        ),
        "delete_wifi_broadcast": (
            integration + "/wifi/broadcasts/{id}",
            "broadcast_id",
            None,
            "id",
        ),
        "unadopt_device": (integration + "/devices/{id}", "device_id", None, "id"),
        # Lane tools: Network v2 / Classic / Protect private / InnerSpace private routes.
        # Each path, resolution list and id field is the one the tool's code uses; the
        # private routes are inventoried (tests/fixtures/private_api/tool_map.json).
        "delete_bgp_config": (v2 + "/bgp/config/{id}", "config_id", v2 + "/bgp/config/all", "_id"),
        "delete_camera_shortcut": (
            protect_api + "/cameras/{camera_id}/shortcuts",
            None,
            None,
            "id",
        ),
        "delete_content_filter": (
            v2 + "/content-filtering/{id}",
            "filter_id",
            v2 + "/content-filtering",
            "_id",
        ),
        "delete_controller_backup": (classic_api + "/cmd/backup", None, None, "id"),
        "delete_dhcp_option": (
            classic + "/dhcpoption/{id}",
            "option_id",
            classic + "/dhcpoption",
            "_id",
        ),
        "delete_digital_twin_layout": (v2 + "/digital-twin/layout", None, None, "id"),
        "delete_doorbell_credential": (
            protect_api + "/cameras/{camera_id}/{credential_type}/{credential_id}",
            None,
            None,
            "id",
        ),
        "delete_energy_saving_policy": (
            v2 + "/energy-saving-policies/{id}",
            "policy_id",
            v2 + "/energy-saving-policies",
            "id",
        ),
        "delete_guest_portal_file": (
            classic + "/portalfile/{id}",
            "file_id",
            classic + "/portalfile",
            "_id",
        ),
        "delete_hotspot_package": (
            classic + "/hotspotpackage/{id}",
            "package_id",
            classic + "/hotspotpackage",
            "_id",
        ),
        "delete_innerspace_plan": (innerspace_api + "/project/plan/{plan_id}", None, None, "id"),
        "delete_liveview": (protect_api + "/liveviews/{liveview_id}", None, None, "id"),
        "delete_nat_rule": (v2 + "/nat/{id}", "rule_id", v2 + "/nat", "_id"),
        "delete_network_members_group": (
            v2 + "/network-members-group/{group_id}",
            None,
            None,
            "id",
        ),
        "delete_ospf_router": (v2 + "/ospf/router/{id}", "router_id", v2 + "/ospf/router", "_id"),
        "delete_policy_engine_rule": (
            v2 + "/object-oriented-network-config/{rule_id}",
            None,
            None,
            "id",
        ),
        "delete_port_automation": (
            v2 + "/port-automations/{id}",
            "automation_id",
            v2 + "/port-automations",
            "id",
        ),
        "delete_power_supervisor": (
            v2 + "/power-supervisors/{id}",
            "supervisor_id",
            v2 + "/power-supervisors",
            "id",
        ),
        "delete_power_supervisor_link": (
            v2 + "/power-supervisors/links/{id}",
            "link_id",
            v2 + "/power-supervisors/links",
            "id",
        ),
        "delete_proav_group": (v2 + "/proav/{kind}/group/{group_id}", None, None, "id"),
        "delete_protect_automation": (
            protect_api + "/automations/{id}",
            "automation_id",
            protect_api + "/automations",
            "id",
        ),
        "delete_protect_backup": (
            protect_api + "/backup/{id}",
            "backup_id",
            protect_api + "/backups",
            "id",
        ),
        "delete_protect_case": (protect_api + "/cases/{case_id}", None, None, "id"),
        "delete_protect_device_tag": (
            protect_api + "/device-tags/{id}",
            "tag_id",
            protect_api + "/device-tags",
            "id",
        ),
        "delete_protect_file": (protect_api + "/files/{file_id}/{asset_id}", None, None, "id"),
        "delete_protect_user_group": (protect_api + "/groups/{group_id}", None, None, "id"),
        "delete_ips_suppression": (
            classic_api + "/rest/setting/ips",
            None,
            None,
            "id",
        ),
        "delete_ptz_patrol": (
            protect_api + "/cameras/{camera_id}/ptz/patrol/{slot}",
            None,
            None,
            "id",
        ),
        "delete_ptz_preset": (
            protect_api + "/cameras/{camera_id}/ptz/preset/{slot}",
            None,
            None,
            "id",
        ),
        "delete_qos_rule": (v2 + "/qos-rules/batch-delete", None, None, "id"),
        "delete_recognition_group": (
            protect_api + "/recognition/{type}/groups/{id}",
            "group_id",
            protect_api + "/recognition/{type}/groups",
            "id",
        ),
        "delete_recordings": (protect_api + "/video", None, None, "id"),
        "delete_ringtone": (protect_api + "/ringtones/{ringtone_id}", None, None, "id"),
        "delete_site": (
            classic_api + "/cmd/sitemgr",
            "site_to_delete",
            prefix + "/api/self/sites",
            "_id",
        ),
        "delete_site_vpn": (classic_api + "/cmd/sitemgr", None, None, "id"),
        "delete_ssl_inspection_certificate": (
            v2 + "/ssl-inspection/certificates/{id}",
            "certificate_id",
            v2 + "/ssl-inspection/certificates",
            "_id",
        ),
        "delete_ssl_inspection_profile": (
            v2 + "/ssl-inspection/profiles/{id}",
            "profile_id",
            v2 + "/ssl-inspection/profiles",
            "_id",
        ),
        "delete_static_dns_record": (
            v2 + "/static-dns/{id}",
            "record_id",
            v2 + "/static-dns",
            "_id",
        ),
        "delete_test_config": (
            v2 + "/test-configs/{id}",
            "test_config_id",
            v2 + "/test-configs",
            "_id",
        ),
        "delete_vpn_client": (
            classic + "/networkconf/{id}",
            "vpn_client_id",
            classic + "/networkconf",
            "_id",
        ),
        "delete_wan_sla": (v2 + "/wan-slas/{id}", "sla_id", v2 + "/wan-slas", "_id"),
        "delete_wireguard_users": (
            v2 + "/wireguard/{id}/users/batch_delete",
            "server_id",
            classic + "/networkconf",
            "_id",
        ),
    }


_DELETE_VERBS = ("delete_", "bulk_delete_", "remove_", "revoke_", "unadopt_")


def _is_delete_tool(name: str) -> bool:
    return name.startswith(_DELETE_VERBS) and name not in RAW_RELAY


@functools.cache
def _lz_DELETION_TOOLS():
    return sorted(name for name in _lz_WRITE_TOOLS() if _is_delete_tool(name))


async def _eligible_ab_every_read_post_is_a_known_read_route(name):
    if name in NO_UPSTREAM:
        return False
    return True


def _sites_schema(t: Any) -> str:
    return json.dumps((t.parameters.get("properties") or {}).get("sites") or {})


@functools.cache
def _lz_SITES_LIST_TOOLS():
    return sorted(
        n
        for n, t in _lz_TOOLS().items()
        if '"type": "array"' in _sites_schema(t) and '"type": "object"' in _sites_schema(t)
    )


def _harness_site_id(host: dict) -> str:
    return "aa" + host["id"][-22:].replace(":", "0").lower().rjust(22, "0")


_SHAPE_EXEMPT = {"key_labels", "errors", "byKey", "incomplete", "incompleteReason", "key_label"}


def _top_keys(payload: Any) -> set[str]:
    if not isinstance(payload, dict):
        return set()
    return {
        k
        for k in payload
        if k not in uh.FRAMING and k not in _SHAPE_EXEMPT and not k.startswith("_")
    }


async def _eligible_ae_empty_or_text_body_raises_naming_the_request(name):
    if name in NO_UPSTREAM:
        return False
    return True


_KEYLABEL_PROMISE = re.compile(r"each record\s+carries an additive\s+_keyLabel")


def _all_description_text(t: Any) -> str:
    """The tool description plus every parameter description, whitespace-normalised."""
    texts = [t.description or ""]
    stack: list[Any] = [t.parameters]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if isinstance(node.get("description"), str):
                texts.append(node["description"])
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return " ".join(" ".join(texts).split())


@functools.cache
def _lz_KEYLABEL_PROMISE_TOOLS():
    return sorted(
        n for n, t in _lz_TOOLS().items() if _KEYLABEL_PROMISE.search(_all_description_text(t))
    )


_VPN_ID = "00000000-0000-4000-9000-000000000038"


_WAN_ID = "00000000-0000-4000-b000-000000fa0040"


_RESOLVING_WRITES: dict[str, tuple[str, str | None, str | None]] = {
    # tool: (id argument, networkconf purpose or None for v2 tags, an id of another purpose)
    "update_device_tag": ("tag_id", None, None),
    "delete_device_tag": ("tag_id", None, None),
    "update_vpn_server": ("server_id", "remote-user-vpn", _WAN_ID),
    "delete_vpn_server": ("server_id", "remote-user-vpn", _WAN_ID),
    "update_site_to_site_tunnel": ("tunnel_id", "site-vpn", _VPN_ID),
    "delete_site_to_site_tunnel": ("tunnel_id", "site-vpn", _WAN_ID),
    "update_wan_interface": ("wan_id", "wan", _VPN_ID),
    # site configuration CRUD: Classic rest/<collection>, v2 apgroups and v2 radius/users,
    # list-first
    **{
        f"{verb}_{kind}": (arg, None, None)
        for kind, arg in (
            ("user_group", "group_id"),
            ("static_route", "route_id"),
            ("radius_account", "account_id"),
            ("radius_profile", "profile_id"),
            ("ap_group", "group_id"),
        )
        for verb in ("update", "delete")
    },
    "delete_port_profile": ("profile_id", None, None),
    "delete_dynamic_dns": ("ddns_id", None, None),
}


_BL_CLASSIC = {
    "user_group": "usergroup",
    "static_route": "routing",
    "radius_profile": "radiusprofile",
    "port_profile": "portconf",
    "dynamic_dns": "dynamicdns",
    "vpn_server": "networkconf",
    "site_to_site_tunnel": "networkconf",
    "wan_interface": "networkconf",
}


def _bl_contract(name: str) -> tuple[str, str, str, bool]:
    """Independent per-tool expected method, GET collection, write collection and batching."""
    verb, kind = name.split("_", 1)
    prefix = f"/v1/connector/consoles/{uh.HOST_ID}/proxy/network"
    method = "PUT" if verb == "update" else "DELETE"
    if kind in _BL_CLASSIC:
        collection = prefix + "/api/s/default/rest/" + _BL_CLASSIC[kind]
        return method, collection, collection, False
    v2 = prefix + "/v2/api/site/default"
    if kind == "device_tag":
        listed = v2 + "/device-tags"
        written = prefix + "/v2/api/device-tags" if verb == "delete" else listed
        return method, listed, written, False
    if kind == "ap_group":
        return method, v2 + "/apgroups", v2 + "/apgroups", False
    assert kind == "radius_account", name
    collection = v2 + "/radius/users"
    return "POST", collection, collection + "/batch_" + verb, True


def _bl_records(up: uh.FakeUpstream, name: str, purpose: str | None) -> list[dict]:
    collection = _bl_contract(name)[1]
    return [
        rec
        for served in up.served
        if 200 <= served.status < 300
        and not served.resolution
        and served.method == "GET"
        and served.path == collection
        for rec in uh.upstream_records(served.body)
        if isinstance(rec, dict)
        and rec.get("_id")
        and (purpose is None or rec.get("purpose") == purpose)
    ]


def _bl_listed(up: uh.FakeUpstream, name: str, purpose: str | None) -> list[str]:
    return [str(rec["_id"]) for rec in _bl_records(up, name, purpose)]


def _bl_addressed_ids(write: uh.Served, name: str = "delete_radius_account") -> list[str]:
    """Addressed ids only when method, exact collection, action and body agree."""
    method, _listed, collection, batch = _bl_contract(name)
    if write.method != method:
        return []
    body = write.sent_json
    if batch:
        if write.path != collection or not (isinstance(body, list) and len(body) == 1):
            return []
        item = body[0]
        if name.startswith("update_"):
            if not isinstance(item, dict):
                return []
            item = item.get("_id")
        return [item] if isinstance(item, str) and item else []
    match = re.fullmatch(re.escape(collection) + r"/([^/]+)", write.path)
    if match is None:
        return []
    addressed = match.group(1)
    if method == "DELETE":
        return [addressed] if body is None else []
    if not isinstance(body, dict) or ("_id" in body and body["_id"] != addressed):
        return []
    return [addressed]


_SENTINEL = "probe-secret-sentinel"


def _schema_types(spec: dict[str, Any], defs: dict[str, Any], _seen: frozenset[str] = frozenset()):
    """The JSON types a parameter schema admits, following ``anyOf`` and ``$ref`` branches
    (the free-form relay body is a recursive union declared once under ``$defs``)."""
    types = {spec.get("type")}
    ref = spec.get("$ref")
    if isinstance(ref, str) and ref not in _seen:
        target = defs.get(ref.rsplit("/", 1)[-1])
        if isinstance(target, dict):
            types |= _schema_types(target, defs, _seen | {ref})
    for branch in spec.get("anyOf", []):
        types |= _schema_types(branch, defs, _seen)
    return types


def _secret_body(value: str) -> dict[str, Any]:
    return {
        "name": "probe-renamed",
        "x_passphrase": value,
        "radius": {"x_secret": value, "port": 1812},
        "peers": [{"private_key": value, "peer": "kept"}],
    }


def _secret_args(tool: Any, value: str) -> tuple[dict[str, Any], set[str]]:
    """Generated args with credential-shaped values in every object and secret parameter."""
    args = tool_args.generated_args(tool)
    props = tool.parameters.get("properties") or {}
    injected: set[str] = set()
    for pname, spec in props.items():
        types = _schema_types(spec, tool.parameters.get("$defs") or {})
        # An unconstrained JSON value also permits an object. Keep the secret
        # probe non-vacuous after a relay body widens from object to any JSON.
        unconstrained = set(spec) <= {"title", "description", "default", "examples", "deprecated"}
        if "object" in types or unconstrained:
            base = args.get(pname) if isinstance(args.get(pname), dict) else {}
            args[pname] = {**base, **_secret_body(value)}
            injected.add(pname)
        elif "string" in types and is_credential_field(pname):
            args[pname] = value
            injected.add(pname)
    return args, injected


async def _secret_run(monkeypatch, name: str, value: str) -> tuple[Any, list, set[str]]:
    up = uh.FakeUpstream()
    args, injected = _secret_args(_lz_TOOLS()[name], value)
    try:
        payload = uh.result_payload(await _call(monkeypatch, name, up, args))
    except ToolError as exc:
        payload = exc
    return payload, [w.sent_json for w in up.writes() if w.sent_json is not None], injected


_RELAY_MUTATION_TOOLS = {
    "POST": "fabric_connector_post",
    "PUT": "fabric_connector_put",
    "PATCH": "fabric_connector_patch",
    "DELETE": "fabric_connector_delete",
}


_RELAY_CLASS_PATHS = {
    "network-integration": "network/integration/v1/sites/{site_id}/networks",
    "network-classic-rest": "network/api/s/{site}/rest/networkconf",
    "network-classic-cmd": "network/api/s/{site}/cmd/devmgr",
    "network-classic-stat": "network/api/s/{site}/stat/device",
    "network-classic": "network/api/s/{site}/set/setting/mgmt",
    "network-classic-controller": "network/api/self",
    "network-v2": "network/v2/api/site/{site}/trafficrules",
    "protect-integration": "protect/integration/v1/sirens/" + uh.ARG_ID + "/play",
    "protect-private": "protect/api/cameras/" + uh.ARG_HEX,
    "innerspace-integration": "innerspace/integration/v1/shapes/" + uh.ARG_ID,
    "innerspace-legacy": "innerspace/api/shapes/" + uh.ARG_ID,
    "access-integration": "access/integration/v1/doors/" + uh.ARG_ID,
    "access-private": "access/api/doors/" + uh.ARG_ID,
}


_AREA_PREFIX = {env: prefix for prefix, env, _enabled, _reason in _connector._AREA_OPT_OUTS}


_RELAY_AREA_CASES = sorted(
    (env, route_class, method)
    for env in _AREA_PREFIX
    for route_class in _RELAY_CLASS_PATHS
    for method in _RELAY_MUTATION_TOOLS
)


RESULT_ENVELOPE_KEYS = frozenset(
    {
        # write outcome
        "status",  # outcome label (dry_run, unchanged, a relayed HTTP status ...)
        "response",  # the upstream write response body, verbatim
        "deleted",  # delete outcome
        "message",  # human-readable outcome of a delete
        "noOp",  # nothing to change: no write was sent
        "verified",  # a read-after confirmed every requested leaf
        "changed",  # whether the write changed the object
        "readBefore",  # the object read before the write, verbatim
        "readAfter",  # the object read after the write, verbatim
        "readAfterError",  # why the read-after failed (the write itself was applied)
        "noOpReason",  # why the relay noOp is null when the read-after did not fail
        "before",  # Protect verified updates: the object before the write, verbatim
        "after",  # Protect verified updates: the object after the write, verbatim
        "subscriber",  # Carrier writes: the subscriber body, verbatim
        "device",  # Mobility writes: the device-detail body, verbatim
        # dry-run preview (dry-run policy)
        "dryRun",
        "preview",
        # per-item and per-key outcomes of fan-out writes and merges
        "byMac",
        "forgotten",
        "errors",
        "byKey",
        # drain markers
        "incomplete",
        "incompleteReason",
        # FastMCP's envelope for a list result
        "result",
        # connector relay envelope
        "method",
        "path",
        "resolvedPath",
        "routeClass",
        "scope",
        "body",
        "contentType",
        "bodyBase64",
        "sizeBytes",
        "writeEnabled",
        # binary body envelope (images, assets)
        "image_base64",
        "content_base64",  # a non-image file (the vehicle-group upload template)
        "size_bytes",
        "content_type",
    }
)


@functools.cache
def _lz_BO_TOOLS():
    return sorted(
        n
        for n in _lz_TOOLS()
        if n not in NO_UPSTREAM and n not in DERIVED and n not in MULTI_SOURCE_COMPOSITE
    )


def _upstream_keys(name: str, up: uh.FakeUpstream) -> set[str]:
    """Top-level keys of every body the tool read; for a record-selection tool (whose
    result is one selected record, or a projection of it) also the record keys."""
    keys: set[str] = set()
    for s in up.served:
        if s.resolution and name not in PRIMARY_RESOLUTION:
            continue
        if isinstance(s.body, dict):
            keys.update(str(k) for k in s.body)
        if name in SELECT:
            for rec in uh.upstream_records(s.body):
                if isinstance(rec, dict):
                    keys.update(str(k) for k in rec)
    return keys


def _invented_keys(name: str, payload: Any, up: uh.FakeUpstream) -> list[str]:
    if not isinstance(payload, dict):
        return []
    upstream = _upstream_keys(name, up)
    return sorted(
        k
        for k in payload
        if not str(k).startswith("_") and k not in upstream and k not in RESULT_ENVELOPE_KEYS
    )


def _empty_body_upstream(name: str) -> uh.FakeUpstream:
    return (
        uh.FakeUpstream(write_body="empty")
        if name in _lz_WRITE_TOOLS()
        else uh.FakeUpstream(get_body="empty")
    )


_BP_WIRE_TOOLS = (
    "restart_device",
    "execute_device_action",
    "execute_port_action",
    "update_network",
    "update_dns_policy",
    "adopt_device",
)


_MAC_ID_PARAMS = ("device_id", "client_id")


_MAC_ONLY = {
    "approve_pending_device": "takes the pending device's MAC (no id exists before adoption)",
}


def _accepts_mac_as_id(name: str, param: str) -> bool:
    props = (_lz_TOOLS()[name].parameters or {}).get("properties") or {}
    return param in props and "UUID or MAC" in (props[param].get("description") or "")


@functools.cache
def _lz_MAC_AS_ID():
    return sorted((n, p) for n in _lz_TOOLS() for p in _MAC_ID_PARAMS if _accepts_mac_as_id(n, p))


_MAC_FORMS = {
    "upper-colon": uh.ARG_MAC.upper(),
    "dash": uh.ARG_MAC.replace(":", "-"),
    "bare": uh.ARG_MAC.replace(":", "").upper(),
}


def _sent(up: uh.FakeUpstream) -> list[tuple[str, str, Any]]:
    return [(s.method, s.path, s.sent_json) for s in up.writes()]


_OFFLINE_MAC = "02:00:5e:ff:ff:fe"


def _carries(obj: Any, value: str) -> bool:
    """``value`` appears as a string anywhere in ``obj`` (a sent JSON body)."""
    if isinstance(obj, str):
        return obj.lower() == value
    if isinstance(obj, dict):
        return any(_carries(v, value) for v in obj.values())
    if isinstance(obj, list):
        return any(_carries(v, value) for v in obj)
    return False


_CONNECTED_ONLY = (re.compile(r"/sites/[^/]+/clients\Z"), re.compile(r"/stat/sta\Z"))


def _connected_only_reads(up: uh.FakeUpstream) -> list[str]:
    return [
        s.path
        for s in up.served
        if s.method == "GET" and any(rx.search(s.path) for rx in _CONNECTED_ONLY)
    ]


_ID_ADDRESSED_CLIENT_WRITES = {
    "execute_client_action": "POST /clients/{clientId}/actions takes the Integration id",
}


_MAC_PARAM_NAMES = ("mac", "macs")


_STAMGR_TOOLS = ("block_client", "unblock_client", "reconnect_client")


def _offline_mac_args(name: str) -> dict[str, Any] | None:
    """Generated args with every MAC-taking argument set to an unlisted MAC (bare, upper
    case), or ``None`` when the tool takes no MAC."""
    args = dict(tool_args.generated_args(_lz_TOOLS()[name]))
    props = (_lz_TOOLS()[name].parameters or {}).get("properties") or {}
    params = [p for n, p in _lz_MAC_AS_ID() if n == name]
    params += [p for p in _MAC_PARAM_NAMES if p in props]
    if not params:
        return None
    for p in params:
        args[p] = _OFFLINE_MAC.replace(":", "").upper()
    return args


@functools.cache
def _lz_BQ2_TOOLS():
    return sorted(
        n
        for n in _lz_WRITE_TOOLS()
        if n not in _ID_ADDRESSED_CLIENT_WRITES and _offline_mac_args(n) is not None
    )


_BR_MAC = re.compile(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\Z|[0-9a-fA-F]{12}\Z")


_BR_HEX = re.compile(r"[0-9a-fA-F:-]+\Z")


def _br_id_args(args: dict[str, Any]) -> list[str]:
    """Top-level string arguments holding a hex id that has a lower-case form to upper."""
    return [
        k
        for k, v in args.items()
        if k not in ("host", "site")
        and isinstance(v, str)
        and _BR_HEX.match(v)
        and not _BR_MAC.match(v)
        and v != v.upper()
    ]


def _br_unknown(value: str) -> str:
    """An id of ``value``'s shape that no upstream list carries (upper-case)."""
    return (value[:-2] + "ee").upper()


@functools.cache
def _lz_BR_TOOLS():
    return sorted(
        n for n in _lz_WRITE_TOOLS() if _br_id_args(tool_args.generated_args(_lz_TOOLS()[n]))
    )


_BR_KNOWN_RESOLVED = {
    "update_port_forward": "forward_id",
    "delete_port_forward": "forward_id",
    "update_traffic_route": "route_id",
    "delete_traffic_route": "route_id",
    "update_user": "user_id",
    "update_dynamic_dns": "ddns_id",
    "update_port_profile": "profile_id",
    "update_wlan_config": "wlan_id",
    "update_hotspot_operator": "operator_id",
    "delete_hotspot_operator": "operator_id",
    "update_arm_profile": "arm_profile_id",
    "update_device_tag": "tag_id",
    "delete_device_tag": "tag_id",
    "update_wan_interface": "wan_id",
    "update_site_to_site_tunnel": "tunnel_id",
    "delete_site_to_site_tunnel": "tunnel_id",
    "allow_network_on_port_profile": "profile_id",
    "exclude_network_on_port_profile": "profile_id",
}


def _br_requests(up: uh.FakeUpstream, payload: Any) -> list[dict[str, Any]]:
    """The writes a call sent (method, raw path, query, body), or -- under dry-run -- the
    previews it returned in their place."""
    sent = [
        {"method": s.method, "path": s.raw_path or s.path, "query": s.query, "body": s.sent_json}
        for s in up.writes()
    ]
    if sent:
        return sent
    previews: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if is_dry_run_preview(node) and isinstance(node.get("preview"), dict):
                pv = node["preview"]
                previews.append(
                    {
                        "method": pv.get("method"),
                        "path": pv.get("path"),
                        "query": pv.get("params"),
                        "body": pv.get("body"),
                    }
                )
                return
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(payload)
    return previews


def _br_diffs(base: Any, got: Any, where: str = "") -> list[tuple[str, Any, Any]]:
    """Every leaf where ``got`` differs from ``base`` (a shape difference is one leaf)."""
    if isinstance(base, dict) and isinstance(got, dict) and base.keys() == got.keys():
        return [d for k in base for d in _br_diffs(base[k], got[k], f"{where}.{k}")]
    if isinstance(base, list) and isinstance(got, list) and len(base) == len(got):
        return [
            d
            for i, (b, g) in enumerate(zip(base, got, strict=True))
            for d in _br_diffs(b, g, f"{where}[{i}]")
        ]
    return [] if base == got else [(where, base, got)]


async def _br_run(
    monkeypatch, name: str, args: dict[str, Any], env: dict[str, str], site_count: int
) -> tuple[list[dict[str, Any]], uh.FakeUpstream]:
    up = uh.FakeUpstream(site_count=site_count, replay_recordings=False)
    res = await _call(monkeypatch, name, up, dict(args), env=env)
    return _br_requests(up, uh.result_payload(res)), up


async def _br_locally_matched(monkeypatch, name: str, args: dict[str, Any], arg: str) -> bool:
    """True when an unknown ``arg`` is refused with no write (the tool matched it in a
    list); False when the tool writes it anyway (forwarded for the upstream to judge)."""
    up = uh.FakeUpstream(replay_recordings=False)
    try:
        await _call(monkeypatch, name, up, {**args, arg: _br_unknown(args[arg])})
    except ToolError:
        assert up.writes() == [], f"{name}: unknown {arg} refused only after a write"
        return True
    return False


def _br_with_body_id(name: str, args: dict[str, Any], value: str, field: str) -> dict[str, Any]:
    """``args`` with every object argument (a write body) carrying ``field: value``."""
    props = _lz_TOOLS()[name].parameters.get("properties") or {}
    out = dict(args)
    for pname, spec in props.items():
        types = {spec.get("type")} | {s.get("type") for s in spec.get("anyOf", [])}
        if "object" in types and isinstance(out.get(pname), dict):
            out[pname] = {**out[pname], field: value}
    return out


_BR_STATES = {
    "default": ({}, 1),
    "dry_run": ({"UNIFI_WRITE_POLICY": "dry-run"}, 1),
    "multi_site": ({}, 2),
}


class _FailedReadAfter(uh.FakeUpstream):
    def __call__(self, req):
        if req.method == "GET" and self.writes():
            self.failed_read_after_calls = getattr(self, "failed_read_after_calls", 0) + 1
            if self.mode == "after_transport":
                raise httpx.ConnectError("catalog read-after transport reason", request=req)
            requested = getattr(self, "_requested", {})
            if not isinstance(requested, dict):
                requested = {"requested": requested}
            body = (
                self._wrong_shape(req.url.path, requested)
                if self.mode == "after_shape"
                else {**requested, "reason": "catalog read-after reason " * 80}
            )
            status = (
                200
                if self.mode == "after_shape"
                else 429
                if self.mode == "after_rate_limit"
                else 404
                if self.mode == "after_not_found"
                else 403
            )
            self._record(req, status, body, False)
            return httpx.Response(status, json=body)
        if req.method in {"PATCH", "PUT", "POST"} and req.content:
            try:
                self._requested = json.loads(req.content)
            except ValueError:
                self._requested = {}
        mode = self.mode
        self.mode = "normal"
        try:
            return super().__call__(req)
        finally:
            self.mode = mode

    def _wrong_shape(self, path: str, requested: dict) -> Any:
        """A read-after body whose shape the route cannot answer.

        A bare array holding the requested record is the documented shape of a v2
        collection or one-record settings route, and Classic and v2 collection readers
        accept a ``{data: [...]}`` envelope or a bare array (``_rows``, ``_singleton``,
        ``require_listed_record``): for those a list of the record is a successful read.
        So the array probe is kept for a route the tool first read as a plain object;
        any other route gets an array whose row is not an object, which no record
        reader accepts (the shape mismatch ``tests/test_invariants_read_after.py`` uses).
        """
        before = [s.body for s in self.served if s.method == "GET" and s.path == path]
        if not before or (isinstance(before[-1], dict) and "data" not in before[-1]):
            return [requested]
        return ["catalog read-after shape"]


def _input_models(annotation):
    from typing import get_args

    from pydantic import BaseModel

    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        yield annotation
        for field in annotation.model_fields.values():
            yield from _input_models(field.annotation)
    else:
        for arg in get_args(annotation):
            yield from _input_models(arg)


class _ClassicFailureUpstream(uh.FakeUpstream):
    def __call__(self, req):
        response = super().__call__(req)
        if "/network/api/" in req.url.path and 200 <= response.status_code < 300:
            body = {
                "meta": {"rc": "error", "msg": "catalog-classic-error"},
                "data": [{"probe": "failed-classic-envelope"}],
                "traceId": "full-classic-reason",
            }
            self.served[-1].body = body
            return httpx.Response(response.status_code, json=body)
        return response


class _ReadAfterFailureUpstream(uh.FakeUpstream):
    failure = "429"

    def __call__(self, req):
        if req.method == "GET" and self.writes() and not uh.is_resolution(req.url.path):
            if self.failure == "runtime":
                raise RuntimeError("catalog read-after failure")
            body = {
                "meta": {"rc": "error", "msg": "catalog read-after failure"},
                "data": [],
                "traceId": "read-after-whole-envelope",
            }
            status = 429 if self.failure == "429" else 500
            self._record(req, status, body, False)
            return httpx.Response(status, json=body)
        return super().__call__(req)


class _NonAffirmativeClassicWriteUpstream(_ProtocolWriteBodyUpstream):
    rc = None

    def __call__(self, req):
        response = super().__call__(req)
        if (
            uh.is_write_request(req.method, req.url.path, uh.request_json(req))
            and uh.family(req.url.path) == "classic"
        ):
            body = self.served[-1].body
            body["meta"] = {} if self.rc is None else {"rc": self.rc}
            self.served[-1].body = body
            return httpx.Response(200, json=body)
        return response


_BAD_RADIUS_DELETES = [
    ("POST", "/v2/api/site/default/firewallgroups/batch_delete", ["record-a"]),
    ("POST", "/v2/api/site/default/radius/users/batch_update", ["record-a"]),
    ("PUT", "/v2/api/site/default/radius/users/batch_delete", ["record-a"]),
    ("DELETE", "/v2/api/site/default/radius/users/batch_delete", None),
    ("POST", "/v2/api/site/default/radius/users/batch_delete", {"_id": "record-a"}),
    ("POST", "/v2/api/site/default/radius/users/batch_delete", [{"_id": "record-a"}]),
    ("POST", "/v2/api/site/default/radius/users/batch_delete", []),
    ("POST", "/v2/api/site/default/radius/users/batch_delete", ["record-a", "record-b"]),
    ("POST", "/v2/api/site/default/radius/users/batch_delete", [None]),
]


def __getattr__(name: str):
    """Lazy module attributes: the catalog-derived names, built on first access.

    ``cti.READ_TOOLS`` etc. keep working for importers without building the catalog
    when this module is imported.
    """
    if name == "TOOLS":
        return LazyCatalog()
    accessor = globals().get(f"_lz_{name}")
    if accessor is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return accessor()
