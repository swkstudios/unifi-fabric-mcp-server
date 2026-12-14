"""Nested MAC fields preserve user pseudonymisation."""

import json

from unifi_fabric.audit_identifiers import IdentifierHasher


def test_user_context_survives_nested_mac_named_fields():
    hasher = IdentifierHasher(bytes(32))
    mac = "aa:bb:cc:dd:ee:ff"
    result = hasher.value({"user": {"mac": {"name": "alice"}, "macs": ["bob", 42, mac]}})
    encoded = json.dumps(result)
    assert "alice" not in encoded and "bob" not in encoded
    values = result["user"][hasher.token("user", "macs")]
    assert values == [
        hasher.token("user", "bob"),
        hasher.token("user", "42"),
        hasher.mac_token(mac),
    ]
