"""Regression coverage for behavior comparison boundaries."""

import copy

import pytest

from scripts import dump_tool_baseline as dump


@pytest.mark.parametrize("base,head", [(True, 1), (False, 0), (1.0, 1), ('{"a":1}', '{"a": 1}')])
def test_type_and_json_text_changes_are_drift(base, head):
    assert dump.diff(base, head)


def test_statistics_has_no_write_representative():
    assert dump.FAMILY_CALLS["statistics"]["write"] is None


def test_l2_preserves_result_and_describe_envelope_descriptions():
    for section in ("calls", "describe"):
        base = {"statistics.json": {section: {"description": "before"}}}
        head = copy.deepcopy(base)
        head["statistics.json"][section]["description"] = "after"
        assert dump.compare(base, head, "l2")


def test_l2_allows_only_tool_and_parameter_descriptions():
    tool = {
        "name": "sample",
        "description": "before",
        "inputSchema": {"properties": {"description": {"type": "string", "description": "before"}}},
    }
    base = {"statistics.json": {"tools": [tool]}}
    head = copy.deepcopy(base)
    head["statistics.json"]["tools"][0]["description"] = "after"
    head["statistics.json"]["tools"][0]["inputSchema"]["properties"]["description"][
        "description"
    ] = "after"
    assert dump.compare(base, head, "l2") == []


def test_l2_preserves_json_text_whitespace_and_schema_defaults():
    text = (
        '{"name":"sample","description":"before","inputSchema":'
        '{"properties":{"default":{"description":"before"}},'
        '"default":{"description":"payload"}}}'
    )
    base = {"x.json": {"describe": {"sample": {"content": [{"type": "text", "text": text}]}}}}
    head = copy.deepcopy(base)
    block = head["x.json"]["describe"]["sample"]["content"][0]
    block["text"] = text.replace("before", "after")
    assert dump.compare(base, head, "l2") == []
    block["text"] = text.replace("payload", "changed")
    assert dump.compare(base, head, "l2")
    block["text"] = text.replace('"name":', '"name": ')
    assert dump.compare(base, head, "l2")


def test_statistics_pins_system_log_in_both_write_policies():
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, patch

    from tests import tool_args

    tools = {"get_system_log": SimpleNamespace()}

    class Session:
        async def __aenter__(self):
            return object()

        async def __aexit__(self, *args):
            pass

    with (
        patch.object(dump, "_tool_objects", AsyncMock(return_value=tools)),
        patch.object(tool_args, "generated_args", return_value={}),
        patch.object(dump, "_session", side_effect=lambda *a: Session()),
        patch.object(dump, "_call", AsyncMock(return_value={})),
    ):
        calls = asyncio.run(dump.capture_calls("statistics"))
    assert calls["read"]["tool"] == "get_system_log"
    assert calls["read_policy_deny"]["env"] == {"UNIFI_WRITE_POLICY": "deny"}
    assert calls["read_policy_dry_run"]["env"] == {"UNIFI_WRITE_POLICY": "dry-run"}
