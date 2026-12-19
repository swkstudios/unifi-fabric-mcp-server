"""Description-driven coverage of all vendored OpenAPI schema properties."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from unifi_fabric import route_secrets
from unifi_fabric.redaction import REDACTION_MASK, is_credential_field, redact_credentials
from unifi_fabric.secret_scrub import log_secret_values, scrub_log_text, secret_scope

ROOT = Path(__file__).parent / "fixtures"
MATERIAL = re.compile(
    r"secret|password|passphrase|private[ _-]?key|psk|token|key|(?<![a-z])pin(?![a-z])",
    re.IGNORECASE,
)
SENTINEL = "synthetic-spec-coverage-sentinel"

# Exact descriptions prevent a new credential with an existing benign name slipping through.
ALLOWLIST = {
    (
        "has_pin",
        "",
    ): "Boolean presence flag: the profile reports whether a PIN is set, never the PIN.",
    (
        "pin",
        "The alarm hub input pin channel",
    ): "Hardware input channel number of an alarm hub event, not a credential.",
    (
        "pin",
        "",
    ): "Alarm hub input channel number in the spec-drift snapshot (descriptions stripped).",
    (
        "metadata",
        "Free-form key/value metadata. The serialized JSON object must not exceed "
        "8192 bytes (8 KiB); a larger object is rejected with 400.",
    ): "Free-form metadata object; key means a map member; children remain recursive.",
    (
        "metadata",
        "Free-form key/value metadata. A supplied object REPLACES the whole "
        "document. Absent leaves it unchanged, and so does JSON null - send an empty"
        " object to empty it. The serialized JSON must not exceed 8192 bytes (8 "
        "KiB); larger is rejected with 400.",
    ): "Free-form metadata object; key means a map member; children remain recursive.",
    (
        "code",
        "Stable machine-readable code, switch on this and never on the message text."
        " unauthorized: missing, malformed, unknown, expired or revoked API key",
    ): "Stable machine-readable error enum, not a credential.",
    (
        "code",
        "Stable machine-readable code, switch on this and never on the message text."
        " insufficient_scope: the key lacks the scope this endpoint requires",
    ): "Stable machine-readable error enum, not a credential.",
    (
        "code",
        "Stable machine-readable code, switch on this and never on the message text."
        " subscriber_not_found: unknown subscriber id, or out of scope for a group-"
        "restricted key",
    ): "Stable machine-readable error enum, not a credential.",
    (
        "code",
        "Stable machine-readable code, switch on this and never on the message text."
        " service_plan_not_found: unknown plan id for this organization; "
        "subscriber_not_found: unknown subscriber id, or out of scope for a group-"
        "restricted key",
    ): "Stable machine-readable error enum, not a credential.",
    (
        "code",
        "Stable machine-readable code, switch on this and never on the message text."
        " organization_not_found: your key's organization is not a registered ISP "
        "fabric; service_plan_not_found: unknown plan id for this organization",
    ): "Stable machine-readable error enum, not a credential.",
    (
        "groupRekeyIntervalSeconds",
        "Group rekey interval in seconds. Sets how often connected device groups are"
        " assigned a new key. If null, then it is disabled. This feature is not "
        "available for IoT configuration.",
    ): "Rekey interval in seconds, not key material.",
    ("presharedKeys", ""): "PPSK container; nested credentials are checked recursively.",
    ("presharedKeyNetworkIds", ""): "Network UUID list referencing PPSK networks.",
    ("modelKey", ""): "Protect model discriminator, not cryptographic key material.",
    (
        "channelCount",
        "If a capability key is absent (`undefined`), the capability should be "
        "treated as not supported. When present, a positive value indicates how many"
        " independent channels of that measurement or input the sensor exposes. For "
        "example, two temperature probes would report as two channels.",
    ): "Capability channel count; key means a schema member.",
    ("keypadSettings", ""): "Keypad settings container; nested properties are checked recursively.",
    ("hasKeypad", "Whether the device has a PIN keypad."): "Keypad capability boolean.",
    ("beepEnabled", "Whether a keypress beeps."): "Keypress sound enable boolean.",
    ("beepVolume", "Keypress beep volume, 0-100%."): "Keypress sound volume percentage.",
    (
        "inputToken",
        "The ONVIF token of the camera digital input",
    ): "ONVIF digital input identifier/container, not an authentication token.",
    (
        "nextToken",
        "Pagination token for fetching the next set of results",
    ): "Pagination cursor, not an authentication token.",
    ("hasKeypad", ""): "Keypad capability boolean.",
    ("inputToken", ""): "ONVIF digital input identifier/container, not an authentication token.",
    ("nextToken", ""): "Pagination cursor, not an authentication token.",
    (
        "personalWifiPassword",
        "(Optional) the guest's own WiFi password, when personal WiFi passwords are on",
    ): (
        "Personal WiFi password object {chosenByGuest, ssid, password}; its nested password field "
        "is masked."
    ),
    (
        "email",
        (
            "(Optional) email address the guest entered on the Hotspot portal; for admin API keys "
            "only, and only when\nthe site's guest data consent allows sharing it"
        ),
    ): (
        "Guest contact detail, not a credential (the description names a consent gate, not a "
        "secret)."
    ),
    (
        "firstName",
        (
            "(Optional) first name the guest entered on the Hotspot portal; for admin API keys "
            "only, and only when the\nsite's guest data consent allows sharing it"
        ),
    ): "Guest name, not a credential.",
    (
        "lastName",
        (
            "(Optional) last name the guest entered on the Hotspot portal; for admin API keys "
            "only, and only when the\nsite's guest data consent allows sharing it"
        ),
    ): "Guest name, not a credential.",
    (
        "chosenByGuest",
        "Whether the guest chose the password on the Hotspot portal",
    ): "Boolean flag on the personal WiFi password object, not the password.",
    (
        "ssid",
        "Name of the WiFi the password joins",
    ): "Network name the personal WiFi password joins, not a credential.",
    (
        "pin_codes",
        "Any of these PINs arms and disarms the profile. Cannot be sent with `pin_code`.",
    ): (
        "PIN list container; each item's code is masked (redaction.py pin_codes -> code), the "
        "title is kept."
    ),
    (
        "pin_codes",
        (
            "Replaces every PIN of the profile, in order. Omit to retain the existing PINs; use "
            "null or an empty array to clear them. Cannot be sent with `pin_code`."
        ),
    ): (
        "PIN list container; each item's code is masked (redaction.py pin_codes -> code), the "
        "title is kept."
    ),
    (
        "arms_without_pin",
        "",
    ): "Boolean: the profile arms without a PIN, never the PIN.",
    (
        "skips_pin_lockout",
        "",
    ): "Boolean: the profile skips PIN lockout, never the PIN.",
    (
        "armIndicatorEnabled",
        "Whether the Arm key blinks while its arm profile is armed.",
    ): "Keypad key-blink indicator setting (enable flag, seconds or percentage), not a credential.",
    (
        "armIndicatorInterval",
        "Seconds between blinks of the Arm key, 1-60.",
    ): "Keypad key-blink indicator setting (enable flag, seconds or percentage), not a credential.",
    (
        "armIndicatorBrightness",
        "Brightness of the Arm key blink, 1-100%.",
    ): "Keypad key-blink indicator setting (enable flag, seconds or percentage), not a credential.",
    (
        "nightIndicatorEnabled",
        "Whether the Night key blinks while its arm profile is armed.",
    ): "Keypad key-blink indicator setting (enable flag, seconds or percentage), not a credential.",
    (
        "nightIndicatorInterval",
        "Seconds between blinks of the Night key, 1-60.",
    ): "Keypad key-blink indicator setting (enable flag, seconds or percentage), not a credential.",
    (
        "nightIndicatorBrightness",
        "Brightness of the Night key blink, 1-100%.",
    ): "Keypad key-blink indicator setting (enable flag, seconds or percentage), not a credential.",
    (
        "personalWifiPassword",
        "",
    ): (
        "Personal WiFi password object {chosenByGuest, ssid, password}; its nested password field "
        "is masked."
    ),
    (
        "pin_codes",
        "",
    ): (
        "PIN list container; each item's code is masked (redaction.py pin_codes -> code), the "
        "title is kept."
    ),
    (
        "key",
        "",
    ): (
        "GET /v1/whoami key metadata container {id, type, expiresAt}; carries display metadata "
        "only, never the API key secret."
    ),
    (
        "grants",
        "v1 authorization state. Empty for a v2 key, which reports keyGrants instead.",
    ): "GET /v1/whoami v1 authorization grant metadata, not a credential.",
    (
        "keyGrants",
        "Per-surface grants of a v2 key; absent for a v1 key.",
    ): "GET /v1/whoami v2 per-surface grant metadata, not a credential.",
    (
        "keyGrants",
        "",
    ): "GET /v1/whoami v2 per-surface grant metadata in the spec-drift snapshot, not a credential.",
    (
        "id",
        "Display id of the calling key. Never the secret.",
    ): "GET /v1/whoami calling key display identifier, explicitly never the secret.",
    (
        "type",
        "API key type.",
    ): "GET /v1/whoami API key type classification, not a credential.",
    (
        "expiresAt",
        "Expiry, or null when the key never expires.",
    ): "GET /v1/whoami API key expiry timestamp, not a credential.",
    (
        "orgId",
        "Owning organization, or null for a personal key.",
    ): "GET /v1/whoami owning organization identifier, not a credential.",
    (
        "userId",
        "Owning user, when the key resolves to one.",
    ): "GET /v1/whoami owning user identifier, not a credential.",
    (
        "appScope",
        "Application scopes granted to the key.",
    ): "GET /v1/whoami granted application scope list, not a credential.",
    (
        "subscriberGroups",
        "Subscriber-group scope of an ISP key. Summarised, not enumerated.",
    ): "GET /v1/whoami ISP subscriber-group scope summary, not a credential.",
}


def collect(root):
    found = []

    def walk(node, source):
        if isinstance(node, dict):
            properties = node.get("properties", {})
            if isinstance(properties, dict):
                for name, schema in properties.items():
                    if not isinstance(schema, dict):
                        continue
                    description = schema.get("description", "")
                    if MATERIAL.search(name + " " + description):
                        found.append((name, description, source + "/properties/" + name))
            for name, value in node.items():
                walk(value, source + "/" + name)
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, f"{source}/{index}")

    for directory in ("openapi", "spec_drift"):
        files = sorted((root / directory).rglob("*.json"))
        assert files, directory
        for path in files:
            walk(json.loads(path.read_text()), str(path.relative_to(root)))
    return found


def assert_coverage(fields):
    unknown = []
    for name, description, source in fields:
        if is_credential_field(name):
            assert redact_credentials({name: SENTINEL})[name] == REDACTION_MASK
        elif (
            name == "code"
            and description == "Secret code to active the voucher using the Hotspot portal"
        ):
            # Option ii: voucher codes are returned unchanged but bound for log scrubbing.
            entries = [e for e in route_secrets.ROUTE_SECRETS if "code" in e.response_log_fields]
            assert entries
            for entry in entries:
                for method in entry.methods:
                    with secret_scope():
                        route_secrets.bind_response(
                            method,
                            entry.relay_path,
                            json.dumps({"code": SENTINEL}).encode(),
                            (("content-type", "application/json"),),
                            status_code=200,
                        )
                        assert SENTINEL in log_secret_values()
                        assert SENTINEL not in scrub_log_text(SENTINEL, log_secret_values())

        elif not ALLOWLIST.get((name, description), "").strip():
            unknown.append(f"{source}: {name}: {description}")
    assert not unknown, "Unclassified secret-like schema properties:\n" + "\n".join(unknown)


def test_vendored_schema_secret_coverage():
    fields = collect(ROOT)
    assert fields
    assert_coverage(fields)


@pytest.mark.parametrize("directory", ["openapi", "spec_drift"])
@pytest.mark.parametrize(
    "name,description",
    [
        ("newSecretMaterial", ""),
        ("innocuous", "Private key for authentication"),
        ("nextToken", "Secret password for authentication"),
    ],
)
def test_new_unclassified_property_fails(tmp_path, directory, name, description):
    for folder in ("openapi", "spec_drift"):
        path = tmp_path / folder / "spec.json"
        path.parent.mkdir()
        path.write_text(
            json.dumps({"properties": {name: {"description": description}}})
            if folder == directory
            else "{}"
        )
    with pytest.raises(AssertionError, match="Unclassified"):
        assert_coverage(collect(tmp_path))
