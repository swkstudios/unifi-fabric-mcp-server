"""Spec conformance: every outgoing request a tool sends matches the published API contract.

Each registered tool is invoked through the shape-faithful fake upstream
(``tests/upstream_harness.py``) with valid arguments, every request it sends is captured,
and each request whose API family has a published OpenAPI spec is checked against that
spec (vendored, pinned, under ``tests/fixtures/openapi/``):

1. the path matches a spec path template and the method is allowed on it;
2. every required path, query and body parameter is present;
3. path and query values validate against their parameter schemas (type, enum);
4. the JSON body validates against the operation's requestBody schema (types, enums,
   required fields, ``additionalProperties``); a body sent to an operation that defines
   no requestBody is a violation;
5. no query parameter the operation does not define.

Why: ``restart_device`` once sent ``{"action": "restart"}`` while the spec allows only
``RESTART``. Every test passed, because nothing compared outgoing requests with the
published contract.

API families without a published spec (Classic REST ``/proxy/network/api/...``, the
Network ``/proxy/network/v2/api/...`` endpoints, and the Protect private
``/proxy/protect/api/...`` endpoints) cannot be checked. Tools that only reach those
families are exempt, derived from ``catalog.json`` (``api_source_id`` is a private source per
``api_sources.is_private``), so a new private tool needs no row. Only a tool whose primary
source is not private yet reaches no spec is listed by hand (``EXPLICIT_UNSPECCED``). A tool
that reaches no specced family without being private or listed fails, so a new specced tool
can never be silently exempt.

A violation that is really a spec defect (the live controller provably needs something
else) is waived per tool in ``WAIVERS`` with evidence; an unused waiver fails the run.
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx
import jsonschema
import pytest
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from tests import tool_args
from tests import upstream_harness as uh
from tests._tool_classes import tool_batches
from unifi_fabric import api_sources, server

ROOT = Path(__file__).resolve().parents[1]
OPENAPI_DIR = Path(__file__).parent / "fixtures" / "openapi"
BASELINE = Path(__file__).parent / "fixtures" / "spec_drift" / "baseline_snapshot.json"

# --------------------------------------------------------------------------- routing
# Console-proxied families: prefix after /v1/connector/consoles/{id} -> spec service.
PROXIED_SPECS = {
    "/proxy/network/integration": "network",
    "/proxy/protect/integration": "protect",
    "/proxy/innerspace/integration": "innerspace",
}
# Console-proxied families with no published spec.
UNSPECCED_PREFIXES = {
    "/proxy/network/api/": "classic",
    "/proxy/network/v2/api/": "v2",
    "/proxy/protect/api/": "protect_private",
    "/proxy/innerspace/api/": "innerspace_private",
    "/proxy/innerspace/health": "innerspace_private",
}
# Families served at api.ui.com directly (no connector prefix).
DIRECT_SPECS = ("site-manager", "mobility", "carrier-fabric")
_CONNECTOR = re.compile(r"^/v1/connector/consoles/[^/]+(?P<rest>/.*)\Z")

# --------------------------------------------------------------------------- policy
# The private-API exemption is derived, not hand-kept. Every tool's primary API source is in
# ``src/unifi_fabric/_generated/catalog.json`` (``api_source_id``, ``<app>/<source>``), and
# ``api_sources.is_private`` says whether that source is a private (unpublished) API. A new
# private tool is therefore exempt the moment it is registered, with no row to add here.
#
# The family each private source routes to (what ``route()`` returns after ``unspecced:``).
# A private source missing from this map fails ``private_tools()``: a new private API family
# also needs a routing prefix in ``UNSPECCED_PREFIXES``, so it is added in one place.
PRIVATE_SOURCE_FAMILY = {
    ("network", "private.classic"): "classic",
    ("network", "private.v2"): "v2",
    ("protect", "private"): "protect_private",
    ("innerspace", "private"): "innerspace_private",
    ("site_manager", "private"): "ea-firewall",
}


@cache
def private_tools() -> dict[str, str]:
    """Tool name -> expected route family, for every tool whose primary ``api_source_id`` is a
    private API (derived from ``catalog.json`` and ``api_sources.is_private``)."""
    catalog = json.loads((ROOT / "src/unifi_fabric/_generated/catalog.json").read_text())
    out: dict[str, str] = {}
    for tool in catalog["tools"]:
        app, _, source = tool["api_source_id"].partition("/")
        if not api_sources.is_private(source):
            continue
        family = PRIVATE_SOURCE_FAMILY.get((app, source))
        assert family is not None, (
            f"{tool['name']}: private API source {app}/{source} has no route family in "
            "PRIVATE_SOURCE_FAMILY (add it, with its prefix in UNSPECCED_PREFIXES)"
        )
        out[tool["name"]] = family
    return out


# Tools whose primary catalog source is private and whose requests are all unspecced, but
# that reach a family other than the primary one: the exact set of families they send to.
# (Private tools that also reach a specced API are validated against that spec instead.)
MIXED_FAMILIES: dict[str, frozenset[str]] = {
    "diagnose_wifi": frozenset({"classic", "v2"}),
    "detach_from_orchestration": frozenset({"classic", "v2"}),
    "migrate_network_to_layer3": frozenset({"classic", "v2"}),
    "control_device_battery": frozenset({"classic", "v2"}),
    "create_wireguard_users": frozenset({"classic", "v2"}),
    "delete_wireguard_users": frozenset({"classic", "v2"}),
    "generate_support_file": frozenset({"classic", "v2"}),
    "get_device_replacement_options": frozenset({"classic", "v2"}),
    "get_openvpn_client_config": frozenset({"classic", "v2"}),
    "list_site_warnings": frozenset({"classic", "v2"}),
    "list_wireguard_users": frozenset({"classic", "v2"}),
    "replace_device": frozenset({"classic", "v2"}),
    "restart_vpn_server": frozenset({"classic", "v2"}),
    "update_device_battery_settings": frozenset({"classic", "v2"}),
    "update_wireguard_users": frozenset({"classic", "v2"}),
    "reset_switch_port": frozenset({"v2"}),
}

# Tools whose primary catalog source is NOT private (official or integration) but whose every
# request still reaches an unspecced family: tool -> the exact families it sends to. Empty
# today; asserted to be exactly unspecced, so a stale row fails.
EXPLICIT_UNSPECCED: dict[str, frozenset[str]] = {}


# Every private-primary tool, with its family. A private tool whose requests also reach a
# published spec is validated against it and is simply not unspecced; the test below asserts
# the unspecced tools are a subset of this plus ``EXPLICIT_UNSPECCED``.
@cache
def unspecced_exempt() -> dict[str, str]:
    """Tool -> reason, derived on first use (never at import: importing this module, as the
    spec-limit and tool-shape generators do, must not read catalog.json)."""
    return {
        **{
            name: f"private API ({family}) has no published OpenAPI spec"
            for name, family in private_tools().items()
        },
        **{name: "no published OpenAPI spec" for name in EXPLICIT_UNSPECCED},
    }


def __getattr__(name: str) -> dict[str, str]:
    if name == "UNSPECCED_EXEMPT":  # PEP 562: sc.UNSPECCED_EXEMPT stays available, lazily
        return unspecced_exempt()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# Tools that send no upstream request at all.
NO_REQUEST: dict[str, str] = {
    "list_configured_api_keys": "reports the server's own key configuration",
    "get_event_stream_status": "reports the server's own event-stream buffers",
    "get_server_diagnostic_bundle": (
        "reads local state by default; opt-in live_probes reuse list_hosts and list_sites"
    ),
}

# Per-tool waivers for violations that are spec defects: {tool: {substring: evidence}}.
WAIVERS: dict[str, dict[str, str]] = {}

# Tools whose request targets an operation the published spec does not define AND the
# live controller does not serve either: spec and controller agree, so these are not spec
# defects, and the tools cannot succeed. Each entry is checked like a waiver (it must still
# match a violation). Empty: every such tool was either removed (reject_pending_device,
# 2026-10-10; forget_device replaces it) or moved onto the route the controller's own UI
# uses (the device-tag, VPN-server, site-to-site-tunnel, RADIUS-profile-create and
# WAN-update writes, now exempt above as unspecced Classic / v2 tools).
UNSERVED_PENDING_DECISION: dict[str, dict[str, str]] = {}

# Arguments that make a tool send a spec-valid request where the shared recipes in
# tests/tool_args.py pick a value that is valid for the tool but not for the API (the
# generic connector relays forward a caller-chosen path and body verbatim).
_RELAY_ID = uh.ARG_ID
CONFORMANCE_ARGS: dict[str, dict[str, Any]] = {
    # The harness IPS setting already suppresses signature 1 globally; a new signature is
    # the call that reaches the PUT.
    "create_ips_suppression": {"signature_id": 2},
    # The documented body names its native network by an id the harness networkconf list
    # does not hold (an unknown network id fails before the POST); this body names the
    # harness network by its Integration id, which the tool converts to the Classic _id.
    "create_port_profile": {
        "profile": {
            "name": "Cameras",
            "forward": "native",
            "tagged_vlan_mgmt": "block_all",
            "native_networkconf_id": tool_args.ARG_ID,
            "poe_mode": "auto",
        }
    },
    # Output channel ids are integers 0 or 1 in the spec (the tools take them as strings
    # and document that); the shared recipe passes a UUID for every *_id argument.
    "alarm_hub_trigger_output": {"output_id": "0"},
    "relay_activate_output": {"output_id": "0"},
    "fabric_connector_post": {
        "path": "network/integration/v1/sites/{site_id}/clients/" + _RELAY_ID + "/actions",
        "body": {"action": "AUTHORIZE_GUEST_ACCESS"},
    },
    "fabric_connector_put": {
        "path": "network/integration/v1/sites/{site_id}/acl-rules/ordering",
        "body": {"orderedAclRuleIds": [_RELAY_ID]},
    },
    "fabric_connector_patch": {
        "path": "network/integration/v1/sites/{site_id}/firewall/policies/" + _RELAY_ID,
        "body": {"loggingEnabled": True},
    },
    "fabric_connector_delete": {
        "path": "network/integration/v1/sites/{site_id}/networks/" + _RELAY_ID,
    },
}


# --------------------------------------------------------------------------- specs
def _nullable_to_jsonschema(node: Any) -> Any:
    """OpenAPI 3.0 ``nullable: true`` -> JSON Schema null admission (3.1 docs pass through)."""
    if isinstance(node, list):
        return [_nullable_to_jsonschema(v) for v in node]
    if not isinstance(node, dict):
        return node
    out = {k: _nullable_to_jsonschema(v) for k, v in node.items()}
    if out.pop("nullable", False) is True:
        if "type" in out:
            types = out["type"] if isinstance(out["type"], list) else [out["type"]]
            out["type"] = [*types, "null"]
            if "enum" in out:
                out["enum"] = [*out["enum"], None]
        else:
            out = {"anyOf": [out, {"type": "null"}]}
    return out


def _closed_allof_to_unevaluated(node: Any) -> Any:
    """``{"allOf": [...], "additionalProperties": false}`` with no own ``properties``
    means "only the properties the allOf branches declare" (Protect liveview bodies).
    Under JSON Schema 2020-12 ``additionalProperties`` cannot see properties declared in
    ``allOf`` branches, so read literally it rejects every key and no body could ever
    conform. ``unevaluatedProperties: false`` is the 2020-12 keyword for the intent and
    still rejects a key no branch declares."""
    if isinstance(node, list):
        return [_closed_allof_to_unevaluated(v) for v in node]
    if not isinstance(node, dict):
        return node
    out = {k: _closed_allof_to_unevaluated(v) for k, v in node.items()}
    if out.get("additionalProperties") is False and "allOf" in out and "properties" not in out:
        del out["additionalProperties"]
        out["unevaluatedProperties"] = False
    return out


@dataclass
class Spec:
    service: str
    doc: dict[str, Any]
    uri: str
    templates: list[tuple[re.Pattern[str], str, int]] = field(default_factory=list)


@cache
def specs() -> dict[str, Spec]:
    manifest = json.loads((OPENAPI_DIR / "manifest.json").read_text())
    out: dict[str, Spec] = {}
    for service, entry in manifest.items():
        doc = json.loads((OPENAPI_DIR / entry["file"]).read_text())
        if str(doc.get("openapi", "")).startswith("3.0"):
            doc = _nullable_to_jsonschema(doc)
        doc = _closed_allof_to_unevaluated(doc)
        spec = Spec(service, doc, f"urn:unifi-openapi:{service}")
        for template in doc["paths"]:
            if "*" in template:
                continue  # Site Manager's connector wildcard: routed to the inner spec
            regex = "^" + re.sub(r"\\\{([^}]+)\\\}", r"(?P<\1>[^/]+)", re.escape(template)) + r"\Z"
            literal = sum(1 for seg in template.split("/") if seg and not seg.startswith("{"))
            spec.templates.append((re.compile(regex), template, literal))
        out[service] = spec
    return out


@cache
def _registry() -> Registry:
    return Registry().with_resources(
        (s.uri, Resource.from_contents(s.doc, default_specification=DRAFT202012))
        for s in specs().values()
    )


def _pointer(*parts: str) -> str:
    return "#/" + "/".join(p.replace("~", "~0").replace("/", "~1") for p in parts)


def _resolve(spec: Spec, node: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Follow a local ``$ref`` (components/parameters, requestBodies); return the target
    and its JSON pointer (None when ``node`` was inline)."""
    ref = node.get("$ref")
    if not ref:
        return node, None
    target: Any = spec.doc
    for part in ref.lstrip("#/").split("/"):
        target = target[part.replace("~1", "/").replace("~0", "~")]
    return target, ref


_ACTIVE_DISCRIMINATIONS: set[tuple[int, str]] = set()


def _discriminator(validator: Any, disc: Any, instance: Any, schema: dict[str, Any]) -> Any:
    """OpenAPI ``discriminator``: the property value must be a ``mapping`` key, and the
    instance must also satisfy the mapped subtype. The specs express many closed value
    sets this way only (Network: device ``action`` is ``RESTART`` via the mapping of
    ``Device action request``), so ignoring the keyword would accept any value.

    Subtypes ``allOf`` their base, which carries the same discriminator again; the guard
    stops that re-entry for the same instance."""
    if not isinstance(instance, dict) or not isinstance(disc, dict):
        return
    prop, mapping = disc.get("propertyName"), disc.get("mapping") or {}
    if not mapping or prop not in instance:
        return
    value = instance[prop]
    if value not in mapping:
        yield jsonschema.ValidationError(
            f"{value!r} is not one of {sorted(mapping)} (discriminator {prop!r})",
            path=[prop],
        )
        return
    guard = (id(instance), mapping[value])
    if guard in _ACTIVE_DISCRIMINATIONS:
        return
    _ACTIVE_DISCRIMINATIONS.add(guard)
    try:
        yield from validator.descend(instance, {"$ref": mapping[value]})
    finally:
        _ACTIVE_DISCRIMINATIONS.discard(guard)


_OpenAPIValidator = jsonschema.validators.extend(
    jsonschema.Draft202012Validator, {"discriminator": _discriminator}
)


def _schema_errors(spec: Spec, pointer: str, instance: Any) -> list[str]:
    validator = _OpenAPIValidator(
        {"$ref": spec.uri + pointer},
        registry=_registry(),
        format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
    )
    errs = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:200]}" for e in errs]


def _coerce(value: str, schema: dict[str, Any]) -> Any:
    """A query/path string as the JSON value its parameter schema describes."""
    types = schema.get("type")
    types = set(types) if isinstance(types, list) else {types}
    if "integer" in types and re.fullmatch(r"-?\d+", value):
        return int(value)
    if "number" in types:
        try:
            return float(value)
        except ValueError:
            return value
    if "boolean" in types and value in ("true", "false"):
        return value == "true"
    return value


def _param_schema(spec: Spec, param: dict[str, Any], ptr: str) -> tuple[dict[str, Any], str]:
    schema = param.get("schema") or {}
    sub, ref = _resolve(spec, schema)
    return sub, (ref or ptr + "/schema")


# --------------------------------------------------------------------------- matching
@dataclass
class Request:
    method: str
    path: str
    query: str
    content: bytes
    content_type: str
    resolution: bool


def route(path: str) -> tuple[str, str]:
    """(service-or-family, path within that API). Family names for unspecced APIs are
    prefixed ``unspecced:``; an unrecognised proxied family is ``unknown``."""
    if re.fullmatch(r"/ea/sites/[^/]+/rest/firewallrule", path):
        return "unspecced:ea-firewall", path
    m = _CONNECTOR.match(path)
    if m:
        rest = m.group("rest")
        for prefix, service in PROXIED_SPECS.items():
            if rest.startswith(prefix + "/"):
                return service, rest[len(prefix) :]
        for prefix, fam in UNSPECCED_PREFIXES.items():
            if rest.startswith(prefix):
                return f"unspecced:{fam}", rest
        return "unknown", rest
    return "direct", path


def _match(spec: Spec, path: str) -> tuple[str, dict[str, str]] | None:
    best: tuple[int, str, dict[str, str]] | None = None
    for regex, template, literal in spec.templates:
        m = regex.match(path)
        if m and (best is None or literal > best[0]):
            best = (literal, template, m.groupdict())
    return None if best is None else (best[1], best[2])


def violations(req: Request) -> tuple[str, list[str]]:
    """(family, problems) for one outgoing request."""
    fam, inner = route(req.path)
    if fam == "unspecced:ea-firewall" and req.method != "POST":
        return fam, [
            f"{req.method} {req.path}: private EA firewall route is classified for POST only"
        ]
    if fam.startswith("unspecced:"):
        return fam, []
    if fam == "unknown":
        return fam, [f"{req.method} {req.path}: proxied API family with no routing rule"]
    if fam == "direct":
        candidates = [specs()[s] for s in DIRECT_SPECS]
    else:
        candidates = [specs()[fam]]
    for spec in candidates:
        hit = _match(spec, inner)
        if hit:
            return spec.service, _operation_problems(spec, hit[0], hit[1], req)
    return fam, [f"{req.method} {req.path}: no path template in {[s.service for s in candidates]}"]


def _operation_problems(
    spec: Spec, template: str, path_values: dict[str, str], req: Request
) -> list[str]:
    where = f"{req.method} {template} [{spec.service}]"
    item = spec.doc["paths"][template]
    method = req.method.lower()
    if method not in item:
        allowed = sorted(m.upper() for m in item if m in {"get", "put", "post", "patch", "delete"})
        return [f"{where}: method not allowed (spec allows {allowed})"]
    op = item[method]
    op_ptr = _pointer("paths", template, method)
    params: dict[tuple[str, str], tuple[dict[str, Any], str]] = {}
    for base_ptr, plist in (
        (_pointer("paths", template), item.get("parameters", [])),
        (op_ptr, op.get("parameters", [])),
    ):
        for i, raw in enumerate(plist):
            p, ref = _resolve(spec, raw)
            params[(p["name"], p["in"])] = (p, ref or f"{base_ptr}/parameters/{i}")
    problems: list[str] = []

    # path parameters
    for (name, loc), (p, ptr) in params.items():
        if loc != "path":
            continue
        if name not in path_values:
            problems.append(f"{where}: path parameter {name} missing")
            continue
        schema, sptr = _param_schema(spec, p, ptr)
        for err in _schema_errors(spec, sptr, _coerce(path_values[name], schema)):
            problems.append(f"{where}: path parameter {name}={path_values[name]!r}: {err}")

    # query parameters
    sent: dict[str, list[str]] = {}
    for k, v in parse_qsl(req.query, keep_blank_values=True):
        sent.setdefault(k, []).append(v)
    defined = {name: pp for (name, loc), pp in params.items() if loc == "query"}
    for name in sorted(set(sent) - set(defined)):
        problems.append(
            f"{where}: unknown query parameter {name!r} (spec defines {sorted(defined)})"
        )
    for name, (p, ptr) in sorted(defined.items()):
        if name not in sent:
            if p.get("required"):
                problems.append(f"{where}: required query parameter {name!r} missing")
            continue
        schema, sptr = _param_schema(spec, p, ptr)
        if schema.get("type") == "array":
            items = schema.get("items") or {}
            value: Any = [_coerce(v, _resolve(spec, items)[0]) for v in sent[name]]
        else:
            if len(sent[name]) > 1:
                problems.append(f"{where}: query parameter {name!r} repeated but not an array")
            value = _coerce(sent[name][0], schema)
        for err in _schema_errors(spec, sptr, value):
            problems.append(f"{where}: query parameter {name}={sent[name]!r}: {err}")

    # body
    body_spec = op.get("requestBody")
    if body_spec is None:
        if req.content:
            problems.append(f"{where}: request body sent but the operation defines none")
        return problems
    body_spec, rb_ref = _resolve(spec, body_spec)
    rb_ptr = rb_ref or f"{op_ptr}/requestBody"
    if not req.content:
        if body_spec.get("required"):
            problems.append(f"{where}: required request body missing")
        return problems
    content = body_spec.get("content", {})
    sent_type = req.content_type.split(";", 1)[0].strip()
    if sent_type not in content:
        problems.append(
            f"{where}: body sent as {sent_type!r}; spec content types {sorted(content)}"
        )
        return problems
    if sent_type == "multipart/form-data":
        if b'Content-Disposition: form-data; name="file"' not in req.content:
            problems.append(f"{where}: multipart body carries no file part")
        return problems
    if sent_type != "application/json":
        return problems
    try:
        body = json.loads(req.content)
    except ValueError:
        return [*problems, f"{where}: body is not valid JSON"]
    schema_ptr = f"{rb_ptr}/content/{_pointer('application/json')[2:]}/schema"
    for err in _schema_errors(spec, schema_ptr, body):
        problems.append(f"{where}: body {err}")
    return problems


# --------------------------------------------------------------------------- capture
class CapturingUpstream(uh.FakeUpstream):
    """The shared fake upstream, also keeping each request's raw body and Content-Type."""

    def __init__(self) -> None:
        super().__init__()
        self.requests: list[Request] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(
            Request(
                req.method,
                req.url.path,
                req.url.query.decode(),
                req.content,
                req.headers.get("content-type", ""),
                uh.is_resolution(req.url.path) and req.method == "GET",
            )
        )
        return super().__call__(req)


def _tool_names() -> list[str]:
    res = server.mcp.list_tools()
    if asyncio.iscoroutine(res):
        res = asyncio.run(res)
    return sorted(t.name for t in res)


@functools.cache
def _lz_TOOL_NAMES():
    return _tool_names()


@cache
def _tools() -> dict[str, Any]:
    # The shared once-per-process catalog (safe inside a running event loop: built at
    # collection by the lazy parametrization, or here on first use outside a loop).
    from tests import _tool_catalog

    return _tool_catalog.tools_by_name()


_EXAMPLE_CALL = re.compile(r"Example call \((?P<name>\w+)\):\s*\n\s*(?=\{)")


def usage_section(name: str) -> str:
    """The tool's ``## <name>`` section of docs/TOOL-USAGE.md ("" when it has none)."""
    text = (Path(__file__).resolve().parents[1] / "docs/TOOL-USAGE.md").read_text()
    marker = f"\n## {name}\n"
    return text.split(marker, 1)[1].split("\n## ", 1)[0] if marker in text else ""


def documented_example(tool: Any) -> dict[str, Any] | None:
    """The JSON arguments of the tool's ``Example call (<name>):`` block, if it has one.

    A description shortened for client limits points at its docs/TOOL-USAGE.md section,
    where the example moved; that example is the documented one and is checked too.
    """
    text = tool.description or ""
    if f"docs/TOOL-USAGE.md#{tool.name}" in text:
        text += "\n" + usage_section(tool.name)
    m = _EXAMPLE_CALL.search(text)
    if m is None or m.group("name") != tool.name:
        return None
    value, _ = json.JSONDecoder().raw_decode(text[m.end() :])
    return value if isinstance(value, dict) else None


def _is_object_param(schema: dict[str, Any]) -> bool:
    branches = [schema, *schema.get("anyOf", [])]
    return any(b.get("type") == "object" for b in branches)


def conformance_args(name: str) -> dict[str, Any]:
    """Valid arguments: the shared recipe (harness host/site/ids), with every request-body
    (object) argument taken from the tool's own documented example, so a documented body
    that contradicts the spec fails here too; then explicit ``CONFORMANCE_ARGS``."""
    tool = _tools()[name]
    args = tool_args.generated_args(tool)
    example = documented_example(tool) or {}
    props = (tool.parameters or {}).get("properties", {})
    for key, value in example.items():
        if key in props and _is_object_param(props[key]):
            args[key] = value
    args.update(CONFORMANCE_ARGS.get(name, {}))
    return args


def capture(name: str, overrides: dict[str, Any] | None = None) -> list[Request]:
    """Every request ``name`` sends with valid arguments and default flags."""
    upstream = CapturingUpstream()
    logging.disable(logging.CRITICAL)
    try:
        with pytest.MonkeyPatch.context() as mp:
            for k, v in tool_args.TOOL_ENV.get(name, {}).items():
                mp.setenv(k, v)
            uh.install(mp, upstream)
            args = conformance_args(name)
            args.update(overrides or {})
            asyncio.run(server.mcp.call_tool(name, args))
    finally:
        logging.disable(logging.NOTSET)
    return upstream.requests


@cache
def captured(name: str) -> list[Request]:
    """``capture(name)``, once per process (shared with ``captured_all``)."""
    return capture(name)


@cache
def captured_all() -> dict[str, list[Request]]:
    return {name: captured(name) for name in _lz_TOOL_NAMES()}


def tool_problems(name: str, requests: list[Request]) -> list[str]:
    seen: list[str] = []
    for req in requests:
        for problem in violations(req)[1]:
            if problem not in seen:
                seen.append(problem)
    return seen


def classify(requests: list[Request]) -> str:
    """``specced`` (some request reaches a published spec), ``unspecced`` (every
    request reaches an unspecced family) or ``none`` (no request)."""
    if not requests:
        return "none"
    fams = {route(r.path)[0] for r in requests if not r.resolution}
    if not fams:
        return "specced"  # only console/site resolution requests, all Site Manager/Network
    return "unspecced" if all(f.startswith("unspecced:") for f in fams) else "specced"


# =========================================================================== tests
def test_private_ea_firewall_route_classification_is_narrow():
    assert route("/ea/sites/example/rest/firewallrule")[0] == "unspecced:ea-firewall"
    assert route("/ea/sites/example/rest/other")[0] == "direct"
    assert route("/ea/sites/example/rest/firewallrule/extra")[0] == "direct"

    def request(method: str, path: str) -> Request:
        return Request(method, path, "", b"", "", False)

    assert violations(request("GET", "/ea/sites/example/rest/firewallrule"))[1]
    assert violations(request("POST", "/ea/sites/example/rest/other"))[1]


def test_vendored_specs_match_the_spec_drift_pins():
    """The vendored contracts are exactly the versions the spec-drift baseline pins."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "vendor_openapi_specs", ROOT / "scripts" / "vendor_openapi_specs.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.check() == []
    pinned = set(json.loads(BASELINE.read_text())["services"])
    assert set(specs()) == pinned == {*PROXIED_SPECS.values(), *DIRECT_SPECS}


@tool_batches("name", lambda: _lz_TOOL_NAMES())
def test_outgoing_requests_conform_to_the_published_spec(name):
    requests = captured_all()[name]
    problems = tool_problems(name, requests)
    waived = {**WAIVERS.get(name, {}), **UNSERVED_PENDING_DECISION.get(name, {})}
    unwaived = [p for p in problems if not any(w in p for w in waived)]
    assert unwaived == [], f"{name}:\n  " + "\n  ".join(unwaived)
    stale = [w for w in waived if not any(w in p for p in problems)]
    assert stale == [], f"{name}: waiver(s) no longer match a violation: {stale}"


def test_exemptions_are_exactly_the_unspecced_tools():
    by_class: dict[str, set[str]] = {"specced": set(), "unspecced": set(), "none": set()}
    for name, requests in captured_all().items():
        by_class[classify(requests)].add(name)
    unspecced = by_class["unspecced"]
    # Derived: every unspecced tool is private-primary in the catalog (or explicitly listed).
    assert unspecced <= set(unspecced_exempt()), (
        "unspecced but neither private in catalog.json nor in EXPLICIT_UNSPECCED: "
        f"{sorted(unspecced - set(unspecced_exempt()))}"
    )
    # An explicit exemption must still be unspecced, so a tool that gains a spec loses it.
    assert set(EXPLICIT_UNSPECCED) <= unspecced, sorted(set(EXPLICIT_UNSPECCED) - unspecced)
    assert not set(EXPLICIT_UNSPECCED) & set(private_tools()), "explicit row is already derived"
    assert set(MIXED_FAMILIES) <= unspecced, sorted(set(MIXED_FAMILIES) - unspecced)
    assert by_class["none"] == set(NO_REQUEST)
    for name in unspecced:
        fams = {route(r.path)[0] for r in captured_all()[name] if not r.resolution}
        wanted = MIXED_FAMILIES.get(name) or EXPLICIT_UNSPECCED.get(name) or {private_tools()[name]}
        assert fams == {f"unspecced:{family}" for family in wanted}, (name, fams)
    validated = by_class["specced"]
    assert len(validated) + len(unspecced) + len(NO_REQUEST) == len(_lz_TOOL_NAMES())
    assert all(n in validated for n in WAIVERS)
    assert all(n in validated for n in UNSERVED_PENDING_DECISION)


def test_every_specced_request_is_validated():
    """Each specced tool's requests resolve to a spec operation (not merely 'no error')."""
    checked = 0
    for name, requests in captured_all().items():
        if classify(requests) != "specced":
            continue
        checked += 1
        services = {violations(r)[0] for r in requests}
        assert services & {*PROXIED_SPECS.values(), *DIRECT_SPECS}, (name, services)
    assert checked >= 100, f"only {checked} specced tools were checked (vacuous)"


# A request the checker must reject, per rule: the checker itself is under test.
_DEV = (
    "/v1/connector/consoles/C:1/proxy/network/integration/v1/sites/"
    "00000000-0000-4000-8000-000000000001/devices/00000000-0000-4000-8000-000000000002/actions"
)


@pytest.mark.parametrize(
    ("req", "needle"),
    [
        (
            Request("POST", _DEV, "", b'{"action": "restart"}', "application/json", False),
            "'restart' is not one of ['RESTART']",
        ),
        (
            Request("POST", _DEV, "", b"{}", "application/json", False),
            "'action' is a required property",
        ),
        (Request("POST", _DEV, "", b"", "", False), "required request body missing"),
        (Request("GET", _DEV, "", b"", "", False), "method not allowed"),
        (Request("POST", _DEV + "/x", "", b"", "", False), "no path template"),
        (
            Request("GET", "/v1/hosts", "limit=5", b"", "", False),
            "unknown query parameter 'limit'",
        ),
        (
            Request("GET", "/v1/connector/consoles/C:1/proxy/other/x", "", b"", "", False),
            "no routing rule",
        ),
    ],
)
def test_checker_rejects_nonconforming_requests(req, needle):
    problems = violations(req)[1]
    assert any(needle in p for p in problems), problems


# ---- Folded from tests/test_r073_beta15_vendor_openapi_specs.py: P15 regression checks.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vendor_openapi_specs as check  # noqa: E402


@pytest.mark.parametrize(
    "error", [FileNotFoundError("missing"), ValueError("bad json"), httpx.ConnectError("transport")]
)
@pytest.mark.parametrize("args,entry", [([], "vendor"), (["--check"], "check")])
def test_input_error_exit_code(monkeypatch, error, args, entry):
    def fail():
        raise error

    monkeypatch.setattr(check, entry, fail)
    assert check.main(args) == 2


@pytest.mark.parametrize("content", [None, "not json"])
def test_missing_or_invalid_vendored_file_is_mismatch(tmp_path, monkeypatch, content):
    import json

    monkeypatch.setattr(check, "VENDOR_DIR", tmp_path)
    monkeypatch.setattr(check, "MANIFEST", tmp_path / "manifest.json")
    pin = {"version": "1", "spec_url": "https://example.test/spec", "endpoints": []}
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "demo": {
                    "version": "1",
                    "source_url": pin["spec_url"],
                    "file": "demo.json",
                    "file_sha256": "unused",
                }
            }
        )
    )
    if content is not None:
        (tmp_path / "demo.json").write_text(content)
    monkeypatch.setattr(check, "pinned_services", lambda: {"demo": pin})
    assert check.main(["--check"]) == 1


def test_vendor_preserves_archived_fixture_without_fetch(tmp_path, monkeypatch):
    import json
    import shutil

    source = check.VENDOR_DIR
    original_manifest = json.loads(check.MANIFEST.read_text())
    entry = original_manifest["carrier-fabric"]
    shutil.copy(source / entry["file"], tmp_path / entry["file"])
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"carrier-fabric": entry}))
    original = (tmp_path / entry["file"]).read_bytes()
    monkeypatch.setattr(check, "VENDOR_DIR", tmp_path)
    monkeypatch.setattr(check, "MANIFEST", manifest)
    pin = dict(check.pinned_services()["carrier-fabric"])
    monkeypatch.setattr(check, "pinned_services", lambda: {"carrier-fabric": pin})

    class NoNetwork:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url):
            raise AssertionError("archived URL was fetched")

    monkeypatch.setattr(httpx, "Client", NoNetwork)
    assert check.vendor() == 0
    assert json.loads(manifest.read_text())["carrier-fabric"] == entry
    assert (tmp_path / entry["file"]).read_bytes() == original
    assert check.check() == []


def test_vendor_scrubs_description_mac_samples_without_changing_schema():
    import json

    sample = {
        "description": "Example device " + ":".join(["00", "11", "22", "33", "44", "55"]),
        "properties": {"address": {"type": "string", "pattern": "unchanged"}},
        "example": {"discard": True},
    }
    rendered = json.loads(check.render(sample))
    assert rendered["description"] == "Example device 02:00:5e:00:00:01"
    assert rendered["properties"] == sample["properties"]
    assert "example" not in rendered
