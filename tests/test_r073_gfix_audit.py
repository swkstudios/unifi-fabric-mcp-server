from unifi_fabric.audit_identifiers import IdentifierHasher


def test_user_object_identifier_key_is_not_logged_in_clear():
    hasher = IdentifierHasher(bytes(32))
    result = hasher.value({"user": {"person@example.invalid": 1, "name": "alice"}})
    assert "person@example.invalid" not in result["user"]
    assert hasher.token("user", "person@example.invalid") in result["user"]
    assert hasher.token("user", "name") in result["user"]


def test_user_object_alphabetic_key_is_not_logged_in_clear():
    hasher = IdentifierHasher(bytes(32))
    result = hasher.value({"user": {"alice": 1}})
    assert "alice" not in result["user"]
    assert hasher.token("user", "alice") in result["user"]


def test_user_object_integer_key_is_not_logged_in_clear():
    hasher = IdentifierHasher(bytes(32))
    result = hasher.value({"user": {12345: 1}})
    assert 12345 not in result["user"]
    assert hasher.token("user", "12345") in result["user"]


def test_user_object_key_with_embedded_mac_keeps_no_identifier_prefix():
    hasher = IdentifierHasher(bytes(32))
    key = "alice-aa:bb:cc:dd:ee:ff"
    result = hasher.value({"user": {key: 1}})
    assert all("alice" not in str(name) for name in result["user"])
    assert hasher.token("user", key) in result["user"]


def test_user_object_mac_key_keeps_mac_correlation():
    hasher = IdentifierHasher(bytes(32))
    key = "aa%3Abb%3Acc%3Add%3Aee%3Aff"
    result = hasher.value({"user": {key: 1}})
    assert hasher.mac_token("aa:bb:cc:dd:ee:ff") in result["user"]
