import json

from unifi_fabric.redaction import mask_error_text


def test_json_string_with_json_boolean_keeps_safe_fields():
    inner = json.dumps(
        {"enabled": True, "password": "synthetic-secret", "reason": "bad_input", "ok": None}
    )
    result = mask_error_text("prefix " + json.dumps(inner))
    assert "synthetic-secret" not in result
    assert "bad_input" in result
    assert "ok" in result
