"""Protect request-body descriptions agree with the Protect spec of the version they name.

Every Protect tool whose description carries a "Request body (Protect <version>, METHOD
path; ...)" block lists the body keys as ``- key: <type ...>``. Each block is checked
against the spec of the version it names: 7.4.114 labels are checked against the pinned Protect
spec (``fixtures/openapi/protect-7.4.114.json``); 7.3.74 is an earlier spec pinned
before 7.4.96 (``fixtures/openapi_archive/protect-7.3.74.json``, archived when 7.4.96 was
pinned, sha256
e58f4bcc969e49ce4efe5d8db47ea6c55f6938979818ef92dc77e091a3fc1d3c as its manifest recorded).
For each listed key the spec documents:

* the stated type matches the spec type (``update_camera`` ``micVolume`` is a number
  1-100, not an object);
* a nested object (or array of objects) names every key the spec gives it, so a caller
  can build ``osdSettings`` / ``ringSettings`` / ``slots`` / ... without the spec;
* every ``minimum`` / ``maximum`` of a nested key is stated as a range next to that key;
* a time unit the spec gives a key (milliseconds, seconds, ...) is stated next to it
  (``pirDuration`` is milliseconds, ``cycleInterval`` seconds).
"""

from __future__ import annotations

import asyncio
import functools
import json
import re
from pathlib import Path
from typing import Any

from tests._tool_catalog import lazy_parametrize
from unifi_fabric import server

_FIXTURES = Path(__file__).parent / "fixtures"
_PROTECT_SPEC = json.loads((_FIXTURES / "openapi" / "protect-7.4.114.json").read_text())
SPECS: dict[str, Any] = {
    "7.4.114": _PROTECT_SPEC,
    "7.3.74": json.loads((_FIXTURES / "openapi_archive" / "protect-7.3.74.json").read_text()),
}
SPEC = _PROTECT_SPEC
_BLOCK_RE = re.compile(r"Request body \(Protect (7\.\d+\.\d+), (\w+) (\S+?);")


def _resolve(node: Any, spec: Any = SPEC) -> Any:
    seen = 0
    while isinstance(node, dict) and "$ref" in node and seen < 20:
        target: Any = spec
        for part in node["$ref"][2:].split("/"):
            target = target[part]
        node = {**target, **{k: v for k, v in node.items() if k != "$ref"}}
        seen += 1
    if isinstance(node, dict) and "allOf" in node:
        merged: dict[str, Any] = {k: v for k, v in node.items() if k != "allOf"}
        props: dict[str, Any] = {}
        for part in node["allOf"]:
            part = _resolve(part, spec)
            props.update(part.get("properties", {}))
            for k, v in part.items():
                if k != "properties":
                    merged.setdefault(k, v)
        if props:
            merged["properties"] = props
        node = merged
    return node


def _tools() -> dict[str, Any]:
    return {t.name: t for t in asyncio.run(server.mcp.list_tools())}


def _documented_bodies() -> list[tuple[str, str, dict[str, Any], dict[str, str]]]:
    """(tool, spec version, spec body properties, {key: documented text}) per body block."""
    out = []
    from tests.test_spec_conformance import usage_section

    for name, tool in sorted(_tools().items()):
        text = tool.description or ""
        if f"docs/TOOL-USAGE.md#{name}" in text:
            # A body block moved out of a shortened description is checked where it lives.
            text += "\n" + usage_section(name)
        match = _BLOCK_RE.search(text)
        if not match:
            continue
        version, method, path = match.group(1), match.group(2).lower(), match.group(3)
        assert version in SPECS, (name, version)
        spec = SPECS[version]
        op = spec["paths"].get(path, {}).get(method)
        assert op is not None and "requestBody" in op, (name, version, method, path)
        body = _resolve(op["requestBody"]["content"]["application/json"]["schema"], spec)
        documented: dict[str, str] = {}
        current: str | None = None
        for line in text[match.start() :].splitlines()[1:]:
            item = re.match(r"^- (\w+): (.*)\Z", line)
            if item:
                current = item.group(1)
                documented[current] = item.group(2)
            elif current and line.startswith("  ") and not line.startswith("    "):
                documented[current] += " " + line.strip()
            elif not line.strip() and documented:
                break
        out.append((name, version, body.get("properties", {}), documented))
    return out


@functools.cache
def _bodies() -> list[tuple[str, str, dict[str, Any], dict[str, str]]]:
    return _documented_bodies()


def _spec_kind(schema: Any, spec: Any = SPEC) -> str:
    schema = _resolve(schema, spec)
    if "enum" in schema or "const" in schema:
        return "enum"
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), None)
    if kind:
        return str(kind)
    if "oneOf" in schema or "anyOf" in schema:
        return "alternatives"
    return "?"


def _nested_object(schema: Any, spec: Any = SPEC) -> dict[str, Any] | None:
    schema = _resolve(schema, spec)
    if schema.get("type") == "array":
        schema = _resolve(schema.get("items", {}), spec)
    return schema if schema.get("properties") else None


def test_the_protect_body_blocks_are_found():
    names = {name for name, _version, _props, _doc in _bodies()}
    assert {"update_camera", "update_sensor", "update_light", "update_chime"} <= names
    assert len(_bodies()) >= 20


def test_every_labelled_version_is_checked_against_its_own_spec():
    """Blocks of both labels exist and each label has its own spec (none is skipped)."""
    versions = {version for _name, version, _props, _doc in _bodies()}
    assert versions == set(SPECS), versions


@lazy_parametrize("tool", lambda: [name for name, _v, _p, _d in _bodies()])
def test_documented_body_keys_match_the_spec(tool):
    _name, version, props, documented = next(b for b in _bodies() if b[0] == tool)
    spec = SPECS[version]
    problems: list[str] = []
    for key, text in documented.items():
        if key not in props:
            problems.append(f"{key}: not in spec")
            continue
        kind = _spec_kind(props[key], spec)
        first = text.split(" ", 1)[0]
        if kind in {"number", "integer"} and not first.startswith(("number", "integer", "one")):
            problems.append(f"{key}: documented {first!r}, spec {kind}")
        if kind == "object" and not first.startswith("object"):
            problems.append(f"{key}: documented {first!r}, spec object")
        nested = _nested_object(props[key], spec)
        if nested is not None:
            for sub, sub_schema in nested["properties"].items():
                if not re.search(rf"\b{re.escape(sub)}\b", text):
                    problems.append(f"{key}.{sub}: not documented")
                    continue
                sub_schema = _resolve(sub_schema, spec)
                low, high = sub_schema.get("minimum"), sub_schema.get("maximum")
                if low is not None and high is not None:
                    if f"{low}-{high}" not in text:
                        problems.append(f"{key}.{sub}: range {low}-{high} not documented")
                elif low is not None and f">= {low}" not in text:
                    problems.append(f"{key}.{sub}: minimum {low} not documented")
        own = _resolve(props[key], spec)
        low, high = own.get("minimum"), own.get("maximum")
        if low is not None and high is not None and f"{low}-{high}" not in text:
            problems.append(f"{key}: range {low}-{high} not documented")
        problems += _unit_problems(key, own, text)
        if nested is not None:
            for sub, sub_schema in nested["properties"].items():
                start = text.find(sub)
                if start >= 0:
                    after = text[start + len(sub) :]
                    later = [after.find(f" {o}:") for o in nested["properties"] if o != sub]
                    end = min([i for i in later if i >= 0], default=len(after))
                    problems += _unit_problems(
                        f"{key}.{sub}", _resolve(sub_schema, spec), after[:end]
                    )
    assert problems == []


_UNITS = {
    "millisecond": ("millisecond", "ms"),
    "second": ("second",),
    "minute": ("minute",),
    "hour": ("hour",),
}


def _unit_problems(key: str, schema: Any, text: str) -> list[str]:
    """The spec's time unit for ``key`` (the first one its description names) is in ``text``."""
    found = re.search(
        r"\b(millisecond|second|minute|hour)s?\b", str(schema.get("description") or ""), re.I
    )
    if not found:
        return []
    unit = found.group(1).lower()
    if any(re.search(rf"\b{word}s?\b", text, re.I) for word in _UNITS[unit]):
        return []
    return [f"{key}: unit {unit}s not documented"]


def test_the_unit_check_flags_a_unitless_key():
    schema = {"description": "How long the light stays on in milliseconds."}
    assert _unit_problems("pirDuration", schema, "number (>= 0)") == [
        "pirDuration: unit milliseconds not documented"
    ]
    assert _unit_problems("pirDuration", schema, "number, ms (>= 0)") == []


def test_ptz_patrol_start_names_the_patrol_slot():
    description = _tools()["ptz_patrol_start"].description or ""
    first_line = description.splitlines()[0]
    assert "patrol slot 0-4" in first_line
    assert "on a preset slot" not in description
