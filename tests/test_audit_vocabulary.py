"""Audit records: default path masking, route templates, closed reasons and ``ref``."""

from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import logging
import re
import sys
import textwrap
from pathlib import Path

import pytest

from tests._synthetic_secrets import synth
from unifi_fabric import audit, audit_vocabulary, write_body
from unifi_fabric import audit_vocabulary as av
from unifi_fabric.audit import AuditSink
from unifi_fabric.audit_vocabulary import (
    OTHER_REASON,
    PATH_MASK,
    REASON_CODES,
    mask_path,
    reason_code,
    route_template,
)
from unifi_fabric.catalog import membership
from unifi_fabric.catalog.membership import family_index
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.families.connector import connector
from unifi_fabric.generated_api_facts.route_manifest import MANIFEST
from unifi_fabric.route_secrets import ROUTE_SECRETS

#: Credential-shaped values of the kinds a relay path segment can carry.
CREDENTIALS = (
    "Ab3xYz9Secret0TokenAb3xYz",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",  # 32 lowercase letters, hex-range only
    "0123456789abcdef0123456789abcdef01234567",  # 40 hex digits
    "correcthorsebatterystaple",
    "S3cr3t.value-with~chars",
)
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
OBJECT_ID = "00aabbccddeeff0011223344"
UUID = "3fa85f64-5717-4562-b3fc-2c963f66afa6"
MAC = "aa:bb:cc:dd:ee:ff"
#: A console host id (gateway MAC, colon, number) in the fake 02:00:5e MAC range the
#: fixture sanitiser reserves for placeholders: no real device has it.
CONSOLE = "02005E000001:123456"


def _connector_write_routes() -> list[tuple[str, str, str]]:
    """Every connector relay route a typed tool writes to, from the generated manifest."""
    routes: list[tuple[str, str, str]] = []
    for tool, entries in MANIFEST["tools"].items():
        for entry in entries:
            path = entry.get("path") or ""
            if entry["method"] in WRITE_METHODS and "/proxy/" in path:
                routes.append((tool, entry["method"], path))
    return routes


def _filled(path: str, value: str) -> str:
    out = []
    for segment in path.split("/"):
        if segment.startswith("{") and segment.endswith("}"):
            out.append(
                "default"
                if segment == "{site}"
                else "abc:123"
                if segment == "{console_id}"
                else value
            )
        else:
            out.append(segment)
    return "/".join(out)


CONNECTOR_WRITES = _connector_write_routes()


def test_the_manifest_has_connector_write_routes_to_prove():
    assert len(CONNECTOR_WRITES) > 300


@pytest.mark.parametrize("credential", CREDENTIALS)
def test_a_credential_in_any_connector_write_route_segment_is_masked(credential):
    """Every connector write route, whether or not it is registered as carrying a secret."""
    for tool, method, template in CONNECTOR_WRITES:
        if not any(
            p in template
            for p in (
                "{id}",
                "{internal_path}",
                "{path}",
                "{filename}",
                "{slot}",
                "{app}",
                "{at}",
                "{source}",
                "{port_idx}",
                "{client_ip}",
            )
        ):
            continue
        path = _filled(template, credential)
        masked = mask_path(path)
        assert credential not in masked, (tool, method, template, masked)
        assert PATH_MASK in masked, (tool, method, template, masked)


@pytest.mark.parametrize("identifier", [OBJECT_ID, UUID, MAC, "12", "192.168.1.20"])
def test_validated_identifiers_stay_so_the_audit_path_stays_useful(identifier):
    for _tool, _method, template in CONNECTOR_WRITES:
        if "{id}" not in template:
            continue
        path = _filled(template.replace("{console_id}", "abc:123"), identifier)
        assert identifier in mask_path(path), (template, mask_path(path))


def test_route_words_sites_and_consoles_stay():
    assert mask_path(
        f"/v1/connector/consoles/{CONSOLE}/proxy/network/api/s/default/rest/networkconf/{OBJECT_ID}"
    ) == (
        f"/v1/connector/consoles/{CONSOLE}/proxy/network/api/s/default/rest/networkconf/{OBJECT_ID}"
    )
    assert (
        mask_path("network/api/s/{site}/rest/networkconf")
        == "network/api/s/{site}/rest/networkconf"
    )


def test_a_registered_credential_route_is_still_listed():
    """A UUID share token stays protected: the caller scrubs it by name first."""
    names = {entry.name for entry in ROUTE_SECRETS if entry.request_path_groups}
    assert "innerspace-shared-project-token" in names


def test_unregistered_route_segment_masked_on_the_real_relay_log_line(caplog):
    """An unregistered relay path, through the real ``_audit_mutation``."""
    secret = "Ab3xYz9Secret0TokenAb3xYz"
    path = f"/proxy/network/api/s/default/rest/user/{secret}"
    with caplog.at_level(logging.INFO, logger=connector.__name__):
        connector._audit_mutation("host-1", "default", "POST", path, True, "success", 200)
    text = caplog.text
    assert "connector-relay-audit" in text
    assert secret not in text
    assert "path=/proxy/network/api/s/default/rest/user/***" in text


def test_registered_uuid_token_is_scrubbed_before_the_shape_mask(caplog):
    """A UUID share token is an identifier shape, so only the registered route protects it."""
    path = f"/proxy/innerspace/api/import/projects/{UUID}"
    with caplog.at_level(logging.INFO, logger=connector.__name__):
        connector._audit_mutation("host-1", None, "POST", path, True, "success", 200)
    assert UUID not in caplog.text


@pytest.mark.parametrize("fmt", ["json", "text"])
def test_unregistered_segment_masked_in_the_audit_stream(tmp_path, fmt):
    log = tmp_path / "audit.log"
    sink = AuditSink(path=str(log), fmt=fmt)
    secret = "Ab3xYz9Secret0TokenAb3xYz"
    sink.record(
        method="PUT",
        path=f"/v1/connector/consoles/abc:1/proxy/network/api/s/default/rest/user/{secret}",
        outcome="success",
        status=200,
    )
    text = log.read_text()
    assert secret not in text
    assert "/rest/user/***" in text


# ------------------------------------------------- routes built at run time
PROTECT = f"/v1/connector/consoles/{CONSOLE}/proxy/protect/api"


@pytest.mark.parametrize(
    "path",
    [
        f"{PROTECT}/unfavorite-events/{OBJECT_ID}",
        f"{PROTECT}/favorite-events/{OBJECT_ID}",
        f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/HD",
        f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/2K",
        f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/4K",
        f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/0.5",
        f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/1",
    ],
)
def test_run_time_protect_routes_stay_unmasked(path):
    assert mask_path(path) == path


@pytest.mark.parametrize(
    "path,masked",
    [
        # A caller-typed value after resolutionScale is not in the closed set.
        (
            f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/correcthorse",
            f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/***",
        ),
        (
            f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/hd",
            f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/***",
        ),
        (
            f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/0.5.1",
            f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/***",
        ),
        (
            f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/123.4567",
            f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/***",
        ),
        # A scale word only counts directly after resolutionScale.
        (f"{PROTECT}/cameras/{OBJECT_ID}/HD", f"{PROTECT}/cameras/{OBJECT_ID}/***"),
        (f"{PROTECT}/cameras/0.5/2K", f"{PROTECT}/cameras/***/***"),
        # A caller-typed word in place of the run-time word stays masked.
        (f"{PROTECT}/unfavorite-eventz/{OBJECT_ID}", f"{PROTECT}/***/{OBJECT_ID}"),
        # The event id stays only when it has an identifier shape.
        (
            f"{PROTECT}/unfavorite-events/Ab3xYz9Secret0TokenAb3xYz",
            f"{PROTECT}/unfavorite-events/***",
        ),
    ],
)
def test_caller_typed_text_in_those_positions_stays_masked(path, masked):
    assert mask_path(path) == masked


@pytest.mark.parametrize("credential", ["Ab3xYz9Secret0TokenAb3xYz", "0.5", "HD"])
def test_a_scrubbed_secret_after_resolution_scale_stays_masked(credential):
    path = f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/{credential}"
    safe = audit._safe_path(path, (credential,))
    assert safe == f"{PROTECT}/cameras/{OBJECT_ID}/resolutionScale/***"
    assert not safe.endswith("/" + credential)


# -------------------------------------------- closed-set Classic setting keys
NETWORK_CLASSIC = f"/v1/connector/consoles/{CONSOLE}/proxy/network/api/s/default"


def test_setting_keys_match_recorded_fixture():
    fixture = (
        Path(__file__).resolve().parent
        / "fixtures/recorded/network_classic/network_api_s_SITE_rest_setting.json"
    )
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    recorded = frozenset(row["key"] for row in payload["body"]["data"] if "key" in row)
    assert len(recorded) == 46
    assert audit_vocabulary._SETTING_KEYS == recorded


def test_every_classic_setting_key_stays_unmasked():
    for key in sorted(audit_vocabulary._SETTING_KEYS):
        path = f"network/api/s/default/rest/setting/{key}"
        assert mask_path(path) == path
        full = f"{NETWORK_CLASSIC}/rest/setting/{key}"
        assert mask_path(full) == full


@pytest.mark.parametrize(
    "path,masked",
    [
        # Caller-typed secret in the key slot stays masked.
        (
            f"{NETWORK_CLASSIC}/rest/setting/Ab3xYz9Secret0TokenAb3xYz",
            f"{NETWORK_CLASSIC}/rest/setting/***",
        ),
        # Wrong case stays masked.
        (
            f"{NETWORK_CLASSIC}/rest/setting/Guest_Access",
            f"{NETWORK_CLASSIC}/rest/setting/***",
        ),
        (
            f"{NETWORK_CLASSIC}/rest/setting/GUEST_ACCESS",
            f"{NETWORK_CLASSIC}/rest/setting/***",
        ),
        # Same key under rest/networkconf stays masked.
        (
            f"{NETWORK_CLASSIC}/rest/networkconf/guest_access",
            f"{NETWORK_CLASSIC}/rest/networkconf/***",
        ),
        # Same key under v2/api/site stays masked.
        (
            f"/v1/connector/consoles/{CONSOLE}/proxy/network/v2/api/site/default/rest/setting/guest_access",
            f"/v1/connector/consoles/{CONSOLE}/proxy/network/v2/api/site/default/rest/setting/***",
        ),
        # Same key outside rest/setting stays masked.
        (
            f"{NETWORK_CLASSIC}/guest_access",
            f"{NETWORK_CLASSIC}/***",
        ),
    ],
)
def test_classic_setting_key_rejects_wrong_value_or_position(path, masked):
    assert mask_path(path) == masked


@pytest.mark.parametrize("credential", ["Ab3xYz9Secret0TokenAb3xYz", "guest_access"])
def test_a_scrubbed_secret_in_setting_key_slot_stays_masked(credential):
    path = f"{NETWORK_CLASSIC}/rest/setting/{credential}"
    safe = audit._safe_path(path, (credential,))
    assert safe == f"{NETWORK_CLASSIC}/rest/setting/***"
    assert not safe.endswith("/" + credential)


def test_safe_path_keeps_classic_guest_access_setting_path():
    path = f"{NETWORK_CLASSIC}/rest/setting/guest_access"
    assert audit._safe_path(path, ()) == path


# ------------------------------------------------------------------------ route templates
def test_every_tool_has_a_unique_well_formed_template():
    templates = {tool: route_template(tool) for tool in family_index()}
    pattern = re.compile(r"[a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+")
    assert all(t and pattern.fullmatch(t) for t in templates.values()), [
        (k, v) for k, v in templates.items() if not (v and pattern.fullmatch(v))
    ]
    assert len(set(templates.values())) == len(templates)


def test_template_examples():
    assert route_template("create_firewall_policy") == "firewall.policies.create"
    assert route_template("fabric_connector_post") == "connector.relay.post"


@pytest.mark.parametrize("name", [None, "", "not_a_known_tool", "../../etc/passwd"])
def test_an_unknown_tool_has_no_template(name):
    assert route_template(name) is None


# ---------------------------------------------------------------- reasons and correlation
@pytest.mark.parametrize(
    "reason",
    [
        "UNIFI_WRITE_POLICY",
        "family:protect=deny",
        "tool:create_network=deny",
        "empty_update",
        "unsafe_path",
        "masked_body",
        "write_denied",
        "missing_api_key_header",
    ],
)
def test_known_reasons_are_codes(reason):
    assert reason_code(reason) == (reason, None)


@pytest.mark.parametrize(
    "reason",
    ["family:not-a-family=deny", "tool:nope=deny", "free text about password=hunter2", "x=y"],
)
def test_free_text_reasons_become_other_with_the_text_for_the_log(reason):
    assert reason_code(reason) == ("other", reason)


@pytest.mark.parametrize("fmt", ["json", "text"])
def test_free_text_reason_stays_out_of_the_record_and_in_the_log_under_ref(tmp_path, caplog, fmt):
    log = tmp_path / "audit.log"
    sink = AuditSink(path=str(log), fmt=fmt)
    secret = "Ab3xYz9Secret0TokenAb3xYz"
    text_reason = f"Unsafe thing happened with {secret} '/p/q?a={secret}'"
    with caplog.at_level(logging.INFO, logger=audit.__name__), audit.audit_call("create_network"):
        sink.record(
            method="POST", path="/sites", outcome="refused", status=None, reason=text_reason
        )
    line = log.read_text()
    assert secret not in line
    ref = re.search(r'"ref":"([0-9a-f-]+)"|ref=([0-9a-f-]+)', line)
    assert ref is not None
    found = ref.group(1) or ref.group(2)
    detail = [r.getMessage() for r in caplog.records if "audit reason detail" in r.getMessage()]
    assert detail and f"ref={found}" in detail[0]
    assert "reason" in line and "other" in line
    if fmt == "json":
        rec = json.loads(line)
        assert rec["reason"] == "other"
        assert rec["route_template"] == route_template("create_network")


def test_one_ref_for_the_whole_tool_call(tmp_path: Path):
    log = tmp_path / "audit.log"
    sink = AuditSink(path=str(log), fmt="json")
    with audit.audit_call("create_network"):
        sink.record(method="POST", path="/sites", outcome="refused", status=None, reason="x")
        sink.record(method="POST", path="/sites", outcome="success", status=200)
    with audit.audit_call("delete_network"):
        sink.record(method="DELETE", path="/sites", outcome="success", status=200)
    recs = [json.loads(line) for line in log.read_text().splitlines()]
    assert recs[0]["ref"] == recs[1]["ref"] != recs[2]["ref"]


def test_exception_text_of_an_error_record_stays_debug_only(tmp_path: Path):
    """The error message is written at debug, never at normal."""
    secret = "Ab3xYz9Secret0TokenAb3xYz"
    for level, expected in (("normal", False), ("debug", True)):
        log = tmp_path / f"{level}.log"
        sink = AuditSink(path=str(log), fmt="json", level=level, calls=True)
        sink.error("create_network", ValueError(f"boom {secret[:6]}"))
        rec = json.loads(log.read_text().strip())
        assert ("message" in rec) is expected, rec


# ---------------------------------------------------- positions are anchored, not patterns
SYNTHETIC = "Ab3xYz9Secret0TokenAb3xYz"
SHORT_SYNTHETIC = "abc123secret"  # fits the site-slug shape


@pytest.mark.parametrize(
    "path",
    [
        f"/proxy/network/api/s/default/connector/consoles/{SYNTHETIC}",
        f"/proxy/network/v1/hosts/{SYNTHETIC}",
        f"/proxy/network/ea/hosts/{SYNTHETIC}",
        f"/v1/connector/consoles/abc/proxy/network/api/s/default/rest/connector/consoles/{SYNTHETIC}",
    ],
)
def test_console_and_host_words_mid_path_keep_nothing(path):
    assert SYNTHETIC not in mask_path(path)


@pytest.mark.parametrize(
    "path",
    [
        f"/proxy/network/rest/api/s/{SHORT_SYNTHETIC}",
        f"/proxy/network/api/s/default/api/s/{SHORT_SYNTHETIC}",
        f"/proxy/network/rest/v1/sites/{SHORT_SYNTHETIC}",
    ],
)
def test_a_site_position_counts_only_right_after_the_app(path):
    assert SHORT_SYNTHETIC not in mask_path(path)


@pytest.mark.parametrize(
    "path",
    [f"/v1/connector/consoles/{SYNTHETIC}/x", f"/v1/hosts/{SYNTHETIC}", f"/ea/hosts/{SYNTHETIC}"],
)
def test_a_relay_path_never_holds_a_console_or_host_position(path, caplog):
    assert SYNTHETIC not in mask_path(path, relay=True)
    with caplog.at_level(logging.INFO, logger=connector.__name__):
        connector._audit_mutation("host-1", None, "POST", path, True, "success", 200)
    assert SYNTHETIC not in caplog.text


def test_console_ids_in_this_module_are_documented_placeholders():
    """A console host id starts with the gateway's MAC, so a literal one here must carry a
    fake prefix (the fixture sanitiser's FAKE_MAC_PREFIXES), never a vendor's real OUI."""
    path = Path(__file__).resolve().parents[1] / ".github/scripts/check_fixtures_sanitization.py"
    spec = importlib.util.spec_from_file_location("_audit_vocabulary_sanitiser", path)
    assert spec is not None and spec.loader is not None
    sanitiser = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sanitiser)
    ids = re.findall(r"\b([0-9A-Fa-f]{12}):\d+\b", Path(__file__).read_text(encoding="utf-8"))
    assert ids  # the module does use MAC-shaped console ids
    assert [i for i in ids if not i.lower().startswith(sanitiser.FAKE_MAC_PREFIXES)] == []


def test_the_server_built_positions_stay():
    console = CONSOLE
    for path in (
        f"/v1/connector/consoles/{console}/proxy/network/api/s/default/rest/networkconf",
        f"/v1/connector/consoles/{console}/proxy/network/v2/api/site/default/trafficrules",
        f"/v1/connector/consoles/{console}/proxy/network/integration/v1/sites/default/networks",
        f"/v1/hosts/{console}",
        f"/ea/hosts/{console}",
    ):
        assert mask_path(path) == path


# -------------------------------------------- upstream text in the log has no credentials
LOGGED_SECRET = synth("passphrase")


@pytest.mark.parametrize("redact", [False, True])
async def test_an_echoed_credential_is_not_logged_with_the_upstream_error(tmp_path, caplog, redact):
    client = UniFiClient(
        Settings(api_key="synthetic-only", audit_log=str(tmp_path / "a.log"), redact_secrets=redact)
    )
    body = json.dumps({"error": "bad", "x_passphrase": LOGGED_SECRET})
    with caplog.at_level(logging.WARNING, logger="unifi_fabric.client"):
        client._audit_write("PUT", "/sites", "http_400", 400, upstream_error=body)
    await client.close()
    assert "upstream write error" in caplog.text and "status=400" in caplog.text
    assert LOGGED_SECRET not in caplog.text


@pytest.mark.parametrize("redact", [False, True])
async def test_a_call_bound_value_across_the_log_cap_leaks_no_prefix(tmp_path, caplog, redact):
    # A value the call bound (a credential argument echoed in free text, not under a
    # credential-named key) is scrubbed from the WHOLE upstream text before the cap cuts
    # it: cutting first would leave a prefix no value scrub can recognise.
    from unifi_fabric.secret_scrub import secret_scope

    secret = synth("call-bound-passphrase") * 2
    lead = " rejected value "
    body = "x" * (2048 - len(lead) - len(secret) // 2) + lead + secret + " end"
    client = UniFiClient(
        Settings(api_key="synthetic-only", audit_log=str(tmp_path / "a.log"), redact_secrets=redact)
    )
    with secret_scope([secret]), caplog.at_level(logging.WARNING, logger="unifi_fabric.client"):
        client._audit_write("POST", "/v1/sites/abc/things", "http_400", 400, upstream_error=body)
    await client.close()
    assert "upstream write error" in caplog.text
    assert secret[:8] not in caplog.text


async def test_audit_level_off_logs_no_upstream_write_error(tmp_path, caplog):
    # UNIFI_AUDIT_LEVEL=off writes no record, so no body line tagged with a ref that
    # matches no record either.
    client = UniFiClient(
        Settings(api_key="synthetic-only", audit_log=str(tmp_path / "a.log"), audit_level="off")
    )
    with caplog.at_level(logging.WARNING, logger="unifi_fabric.client"):
        client._audit_write("PUT", "/sites", "http_400", 400, upstream_error='{"error": "bad"}')
    await client.close()
    assert "upstream write error" not in caplog.text


@pytest.mark.parametrize("redact", [False, True])
async def test_a_credential_cut_by_the_log_cap_is_still_masked(tmp_path, caplog, redact):
    client = UniFiClient(
        Settings(api_key="synthetic-only", audit_log=str(tmp_path / "a.log"), redact_secrets=redact)
    )
    prefix = json.dumps({"note": "n" * 2000})[:-1] + ', "x_passphrase": "'
    body = prefix + LOGGED_SECRET * 4 + '"}'
    with caplog.at_level(logging.WARNING, logger="unifi_fabric.client"):
        client._audit_write("PUT", "/sites", "http_400", 400, upstream_error=body)
    await client.close()
    assert LOGGED_SECRET[:8] not in caplog.text


def test_a_free_text_reason_is_masked_in_the_log(tmp_path, caplog):
    sink = AuditSink(path=str(tmp_path / "a.log"), fmt="json")
    reason = json.dumps({"detail": "refused", "x_passphrase": LOGGED_SECRET})
    with caplog.at_level(logging.INFO, logger=audit.__name__):
        sink.record(method="POST", path="/sites", outcome="refused", status=None, reason=reason)
    assert "audit reason detail" in caplog.text
    assert LOGGED_SECRET not in caplog.text


# The audit line reset_guest_access_settings' restore actually produces: an update_setting
# call whose arguments name the key twice, in ``setting_key`` and in the read-back
# payload's own ``key`` field.
@pytest.mark.parametrize(
    "extra,kept",
    [
        ({}, True),
        # The same value in a real credential field is still a bound secret.
        ({"x_password": "guest_access"}, False),
    ],
)
async def test_update_setting_audit_path_keeps_the_key_its_payload_echoes(
    monkeypatch, tmp_path, extra, kept
):
    from tests import test_cross_tool_invariants as cti
    from tests import tool_args
    from tests import upstream_harness as uh

    log = tmp_path / "audit.jsonl"
    args = {
        **tool_args.generated_args(cti.TOOLS["update_setting"]),
        "setting_key": "guest_access",
        "payload": {
            "_id": "00aabbccddeeff0011223344",
            "key": "guest_access",
            "portal_enabled": True,
            **extra,
        },
    }
    env = {"UNIFI_AUDIT_LOG": str(log), "UNIFI_AUDIT_LOG_FORMAT": "json"}
    stored = {"_id": "00aabbccddeeff0011223344", "key": "guest_access", "portal_enabled": False}
    upstream = uh.FakeUpstream(
        classic_rc_body={"meta": {"rc": "ok"}, "data": [stored]}, classic_rc_methods=("GET",)
    )
    await cti._call(monkeypatch, "update_setting", upstream, args=args, env=env)
    paths = [
        r["path"]
        for r in map(json.loads, log.read_text().splitlines())
        if r.get("event", "audit") == "audit" and r.get("method") == "PUT"
    ]
    assert len(paths) == 1
    assert paths[0].endswith("/rest/setting/" + ("guest_access" if kept else PATH_MASK)), paths


# The discovery meta-tools (the default UNIFI_TOOL_MODE) wrap the same call: the audit
# path's last segment must survive there too, and a real credential must still be bound.
def _setting_args(secret: str) -> dict:
    return {
        "host": "h",
        "site": "default",
        "setting_key": "guest_access",
        "payload": {"key": "guest_access", "portal_enabled": True, "x_password": secret},
    }


@pytest.mark.parametrize(
    "wrapper,inner",
    [
        ("call_write_tool", "update_setting"),
        ("call_read_tool", "get_setting"),
        (None, "update_setting"),  # direct full-mode call
        (None, "get_setting"),
    ],
)
def test_call_credential_values_unwraps_discovery_setting_calls(wrapper, inner):
    from unifi_fabric.refusal_audit import call_credential_values

    secret = synth("setting-secret")
    args = _setting_args(secret)
    values = (
        call_credential_values(wrapper, {"name": inner, "arguments": args})
        if wrapper
        else call_credential_values(inner, args)
    )
    assert secret in values
    assert "guest_access" not in values


def test_call_credential_values_keeps_outer_fields_of_a_wrapper():
    from unifi_fabric.refusal_audit import call_credential_values

    secret, outer = synth("inner-secret"), synth("outer-secret")
    values = call_credential_values(
        "call_write_tool",
        {"name": "update_setting", "arguments": _setting_args(secret), "x_password": outer},
    )
    assert secret in values and outer in values and "guest_access" not in values


@pytest.mark.parametrize(
    "arguments",
    [
        {"name": 5, "arguments": {"x_password": "S"}},
        {"name": "update_setting", "arguments": "not-a-dict", "x_password": "S"},
        {"arguments": {"x_password": "S"}},
    ],
)
def test_call_credential_values_malformed_wrapper_masks_outer_fields(arguments):
    from unifi_fabric.refusal_audit import call_credential_values, unwrap_dispatch

    assert unwrap_dispatch("call_write_tool", arguments) is None
    assert "S" in call_credential_values("call_write_tool", arguments)


def test_call_credential_values_only_unwraps_the_dispatch_tools():
    from unifi_fabric.refusal_audit import call_credential_values

    values = call_credential_values(
        "some_other_tool", {"name": "update_setting", "arguments": {"setting_key": "guest_access"}}
    )
    assert values == []


# ---------------------------------------------------------------------------
# Every refusal the body guard audits has a code in the closed reason vocabulary.
#
# ``audit_vocabulary.reason_code`` maps a reason outside the closed list to ``other`` and
# moves its text to the server log. A code the server itself passes must be in the list.


def _audited_reasons() -> set[str]:
    """Every literal reason ``EmptyUpdateMiddleware`` passes to its audit hook."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(write_body.EmptyUpdateMiddleware)))
    found: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "_audit"
            and len(node.args) == 2
            and isinstance(node.args[1], ast.Constant)
        ):
            found.add(str(node.args[1].value))
    return found


def test_required_body_fields_is_a_closed_reason_code() -> None:
    assert "required_body_fields" in REASON_CODES
    assert reason_code("required_body_fields") == ("required_body_fields", None)


def test_every_reason_the_body_guard_audits_is_a_closed_code() -> None:
    audited = _audited_reasons()
    assert {"empty_update", "required_body_fields"} <= audited  # the scan finds them
    assert {reason: reason_code(reason) for reason in audited} == {
        reason: (reason, None) for reason in audited
    }


def test_free_text_is_still_recorded_as_other() -> None:
    text = "Missing required field(s) orderedAclRuleIds in a body"
    assert reason_code(text) == (OTHER_REASON, text)


# ---- Folded from tests/test_r073_beta26_one_catalog_readers.py: The audit vocabulary and the
#   site figures read the one explicit inventory.
#
# The family-modules specification says one metadata source per tool drives registration,
# selection, the site statistics, the discovery meta-tools and the audit vocabulary, with "no
# second inventory anywhere". ``tests/test_audit_vocabulary.py`` proves every inventory tool
# has a route template and ``tests/test_site_stats.py`` proves the committed figure equals the
# registered catalog; neither proves that the reader follows the inventory rather than a copy
# of it. These tests drop a member from the inventory and require both readers to follow, and
# require the committed figure to equal the inventory itself.
ROOT = Path(__file__).resolve().parents[1]

_spec = importlib.util.spec_from_file_location("site_stats", ROOT / "scripts" / "site_stats.py")
assert _spec and _spec.loader
site_stats = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = site_stats
_spec.loader.exec_module(site_stats)

#: A tool that has both a route template and a deny token in the audit vocabulary.
TOOL = "create_firewall_policy"


def _without(name: str) -> tuple[membership.Member, ...]:
    return tuple(member for member in membership.MEMBERS if member.name != name)


def test_the_committed_site_figure_is_the_size_of_the_inventory() -> None:
    stats = json.loads((ROOT / "docs" / "site-stats.json").read_text())
    tools_doc = (ROOT / "docs" / "TOOLS.md").read_text()
    assert stats["tools"] == len(membership.MEMBERS) == site_stats.tools_doc_count(tools_doc)


def test_the_route_template_follows_the_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    assert av.route_template(TOOL) == "firewall.policies.create"
    monkeypatch.setattr(membership, "MEMBERS", _without(TOOL))
    assert av.route_template(TOOL) is None


def test_the_deny_token_follows_the_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    token = f"tool:{TOOL}=deny"
    assert av.reason_code(token) == (token, None)
    monkeypatch.setattr(membership, "MEMBERS", _without(TOOL))
    assert av.reason_code(token) == (av.OTHER_REASON, token)


def test_the_route_words_come_from_the_generated_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    from unifi_fabric.generated_api_facts import route_manifest

    seeded = {"version": 1, "baseline": {}, "tools": {"x": [{"method": "GET", "path": "/v1/zzz"}]}}
    assert "zzz" not in av._route_words()
    monkeypatch.setattr(route_manifest, "MANIFEST", seeded)
    av._route_words.cache_clear()
    try:
        assert "zzz" in av._route_words()
    finally:
        monkeypatch.undo()
        av._route_words.cache_clear()
