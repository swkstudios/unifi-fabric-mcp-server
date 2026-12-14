"""UNIFI_AUDIT_HMAC_IDENTIFIERS: a list or object under a user-named key is tokenised.

A debug-level audit record carries the call's arguments and body. A user-named field
(``email``, ``user``, ``user_id`` ...) whose value is a list or an object must not reach
the record in clear: every string and integer inside it is replaced by a token.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

import pytest

from unifi_fabric.audit_identifiers import IdentifierHasher

TOKEN = re.compile(r"hmac:[0-9a-f]{32}")


@pytest.fixture
def hasher() -> IdentifierHasher:
    return IdentifierHasher(os.urandom(32))


def _planted(prefix: str) -> str:
    return f"{prefix}{os.urandom(4).hex()}@example.test"


@pytest.mark.parametrize("key", ["email", "user", "user_id", "userEmail", "admin", "admin-name"])
def test_a_list_under_a_user_named_key_is_tokenised(hasher: IdentifierHasher, key: str) -> None:
    first, second = _planted("op"), _planted("ad")
    out = hasher.record_fields({"arguments": {key: [first, second, 4711]}})
    text = json.dumps(out)
    assert first not in text and second not in text and "4711" not in text
    assert out["arguments"][key] == [
        hasher.token("user", first),
        hasher.token("user", second),
        hasher.token("user", "4711"),
    ]


def test_an_object_under_a_user_named_key_is_tokenised(hasher: IdentifierHasher) -> None:
    address, name = _planted("op"), "planted-" + os.urandom(4).hex()
    body = {"user": {"id": 90210, "name": name, "contact": {"primary": address}, "enabled": True}}
    out = hasher.record_fields({"body": body})
    text = json.dumps(out)
    assert address not in text and name not in text and "90210" not in text
    assert out["body"]["user"] == {
        hasher.token("user", "id"): hasher.token("user", "90210"),
        hasher.token("user", "name"): hasher.token("user", name),
        hasher.token("user", "contact"): {
            hasher.token("user", "primary"): hasher.token("user", address)
        },
        hasher.token("user", "enabled"): True,  # a flag identifies nobody
    }


def test_nested_lists_and_objects_are_tokenised_at_every_depth(hasher: IdentifierHasher) -> None:
    values = [_planted(f"n{i}") for i in range(4)]
    body = {"email": [[values[0]], {"cc": [values[1], {"bcc": values[2]}]}, values[3]]}
    out = hasher.record_fields({"body": body})
    text = json.dumps(out)
    assert not [v for v in values if v in text]
    assert len(TOKEN.findall(text)) == 6


def test_a_top_level_user_field_holding_a_list_is_tokenised(hasher: IdentifierHasher) -> None:
    first = _planted("top")
    out = hasher.record_fields({"email": [first], "user": {"name": first}})
    assert first not in json.dumps(out)
    assert out["email"] == [hasher.token("user", first)]


def test_the_same_identifier_gives_the_same_token_in_every_position(
    hasher: IdentifierHasher,
) -> None:
    address = _planted("same")
    out = hasher.record_fields(
        {"body": {"email": address, "user": [address], "admin": {"email": address}}}
    )
    token = hasher.token("user", address)
    assert out["body"] == {
        "email": token,
        "user": [token],
        "admin": {hasher.token("user", "email"): token},
    }


def test_a_mac_inside_a_user_object_keeps_its_mac_token(hasher: IdentifierHasher) -> None:
    mac = ":".join(f"{b:02x}" for b in os.urandom(6))
    out = hasher.record_fields({"body": {"user": {"mac": mac, "macs": [mac]}}})
    assert mac not in json.dumps(out)
    assert out["body"]["user"] == {
        hasher.token("user", "mac"): hasher.mac_token(mac),
        hasher.token("user", "macs"): [hasher.mac_token(mac)],
    }


def test_values_that_identify_nobody_are_kept(hasher: IdentifierHasher) -> None:
    body: dict[str, Any] = {"user": [None, True, False, 1.5, "", [], {}]}
    assert hasher.record_fields({"body": body})["body"] == body


def test_a_user_value_nested_past_the_depth_bound_is_never_written_in_clear(
    hasher: IdentifierHasher,
) -> None:
    address = _planted("deep")
    nested: Any = address
    for _ in range(200):
        nested = [nested]
    out = hasher.record_fields({"body": {"email": nested}})
    assert address not in json.dumps(out)


def test_scalar_user_fields_and_other_fields_are_unchanged(hasher: IdentifierHasher) -> None:
    address = _planted("one")
    out = hasher.record_fields({"body": {"email": address, "names": ["kept"], "count": 3}})
    assert out["body"] == {"email": hasher.token("user", address), "names": ["kept"], "count": 3}


@pytest.mark.parametrize(
    "field,value", [("email", "synthetic-user@example.test"), ("mac", "aa:bb:cc:dd:ee:ff")]
)
def test_an_identifier_beyond_the_general_depth_limit_is_one_token(hasher, field, value):
    nested = {field: value}
    for _ in range(66):
        nested = [nested]
    out = hasher.record_fields({"body": nested})
    text = json.dumps(out)
    assert value not in text
    assert len(TOKEN.findall(text)) == 1
    leaf = out["body"]
    for _ in range(65):
        assert isinstance(leaf, list)
        leaf = leaf[0]
    assert isinstance(leaf, str) and TOKEN.fullmatch(leaf)
