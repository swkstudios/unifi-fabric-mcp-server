"""Regression checks for unquoted secret fields in configuration samples."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "sanitization", ROOT / ".github/scripts/check_fixtures_sanitization.py"
)
san = importlib.util.module_from_spec(spec)
spec.loader.exec_module(san)


@pytest.mark.parametrize(
    "text",
    [
        "x_authkey: inventedSensitiveValue\n",
        "x_authkey=inventedSensitiveValue\n",
        "x_authkey: inventedSensitiveValue # note\n",
    ],
)
def test_unquoted_secret_is_rejected(text):
    assert any("x_* secret" in hit for hit in san.scan_text("config/sample.yaml", text))


@pytest.mark.parametrize(
    "value", ["REDACTED", "<your-key>", "${AUTH_KEY}", "key-0001", "", "# comment", "{}", "[]"]
)
def test_placeholder_or_container_remains_valid(value):
    assert not san.x_field_line_hits("x_authkey: " + value)


def test_quoted_whitespace_and_container_values_stay_rejected():
    for value in (" REDACTED ", "{}", "[]"):
        assert san.x_field_line_hits('x_authkey: "' + value + '"')
