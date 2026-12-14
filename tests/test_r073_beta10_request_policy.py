"""A policy setting made malformed after startup fails closed in the request evaluator.

The request-policy evaluator reads the operator policy from the environment on every
call. The settings are validated at startup; if one is changed to a malformed value
afterwards, the evaluator must not raise on every call: it applies the fail-closed policy
(the startup exposure, every write denied), as ``policy.current()`` does.
"""

from __future__ import annotations

import json

import pytest
from fastmcp.exceptions import ToolError

from tests import tool_args
from tests import upstream_harness as uh
from tests._tool_catalog import tools_by_name
from unifi_fabric import policy as sp
from unifi_fabric import request_policy as rp
from unifi_fabric import server

#: (setting, a value the startup grammar refuses)
MALFORMED = [
    ("UNIFI_WRITE_POLICY", "not-a-policy"),
    ("UNIFI_WRITE_POLICY", "   "),
    ("UNIFI_WRITE_EXCEPTIONS", "family:network"),
    ("UNIFI_FAMILY_ALLOW", "no-such-family"),
    ("UNIFI_EXCLUDE", "family:"),
]


def _no_headers(_name: str) -> list[str] | None:
    return None


@pytest.fixture
def evaluator(monkeypatch: pytest.MonkeyPatch) -> rp.RequestPolicy:
    monkeypatch.setattr(rp, "_CATALOG", rp._CATALOG)  # restore the module catalog afterwards
    monkeypatch.setattr(sp, "_fail_closed_reported", set())
    return rp.RequestPolicy(lambda: {}, headers=_no_headers)


@pytest.mark.parametrize(("setting", "value"), MALFORMED)
def test_a_malformed_setting_fails_closed_instead_of_raising(
    monkeypatch: pytest.MonkeyPatch, evaluator: rp.RequestPolicy, setting: str, value: str
) -> None:
    monkeypatch.setenv(setting, value)
    with pytest.raises(sp.StartupRefusal):  # the value is one the startup gate refuses
        sp.operator_policy({setting: value}, None)
    effective, ignored = evaluator.evaluate()
    assert effective.write_policy == "deny"
    assert effective.write_exceptions == ()
    assert ignored == ()
    assert evaluator.operator() == sp.fail_closed_policy()


def test_the_startup_exposure_is_kept_and_only_writes_are_denied(
    monkeypatch: pytest.MonkeyPatch, evaluator: rp.RequestPolicy
) -> None:
    startup = sp.operator_policy(
        {"UNIFI_WRITE_POLICY": "allow", "UNIFI_FAMILY_ALLOW": "network,protect"}, None
    )
    sp.install_catalog(None, startup)
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "not-a-policy")
    effective, _ignored = evaluator.evaluate()
    assert effective.exposed_families == startup.exposed_families == {"network", "protect"}
    assert effective.exclusions == startup.exclusions
    assert effective.write_policy == "deny"


def test_the_startup_token_is_reported_once_and_no_value_is_echoed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    evaluator: rp.RequestPolicy,
) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "planted-malformed-value-0001")
    capsys.readouterr()
    for _ in range(3):
        evaluator.evaluate()
    err = capsys.readouterr().err
    assert "planted-malformed-value-0001" not in err
    assert len([line for line in err.splitlines() if line.strip()]) == 1, err


def test_a_request_header_still_tightens_the_fail_closed_policy(
    monkeypatch: pytest.MonkeyPatch, evaluator: rp.RequestPolicy
) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "not-a-policy")

    def headers(name: str) -> list[str] | None:
        return ["network"] if name == sp.FAMILY_ALLOW_HEADER else None

    effective, _ignored = evaluator.evaluate(headers)
    assert effective.write_policy == "deny"
    assert effective.exposed_families == {"network"}


def test_a_valid_setting_is_evaluated_as_before(
    monkeypatch: pytest.MonkeyPatch, evaluator: rp.RequestPolicy
) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "dry-run")
    effective, _ignored = evaluator.evaluate()
    assert effective.write_policy == "dry-run"


async def test_through_the_server_a_read_runs_and_a_write_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sp, "_fail_closed_reported", set())
    upstream = uh.FakeUpstream()
    uh.install(monkeypatch, upstream)
    name = "update_wlan_config"
    tool_args.prepare_upstream(name, upstream)
    args = tool_args.generated_args(tools_by_name()[name])
    # The setting becomes malformed after the server started.
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "not-a-policy")
    listed = await server.mcp.call_tool("list_hosts", {})
    assert uh.result_payload(listed) is not None
    with pytest.raises(ToolError) as caught:
        await server.mcp.call_tool(name, args)
    refusal = json.loads(str(caught.value))
    assert refusal["error"]["code"] == rp.WRITE_DENIED
    assert upstream.writes() == []
