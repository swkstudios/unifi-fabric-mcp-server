"""C2: count bounds and multipart grammar retain the correct refusal policy."""

import pytest

from unifi_fabric import refusals
from unifi_fabric.families.protect import protect


def test_poll_upper_bound_refusal_is_registered():
    with pytest.raises(ValueError) as caught:
        protect._validate_collector_controls(101, 0)
    refusal = refusals.classify(str(caught.value))
    assert refusal is not None
    assert refusal.id == "collector-control-bounds"
    assert refusal.category == refusals.RULED_KEEP
    assert "1 to 100" in refusal.citation


@pytest.mark.parametrize(
    "message",
    [
        "filename must be a string without CR or LF",
        "content_type must be a MIME type without CR or LF",
    ],
)
def test_ringtone_header_grammar_has_its_own_selector_entry(message):
    refusal = refusals.classify(message)
    assert refusal is not None
    assert refusal.id == "protect-assets-multipart-headers"
    assert refusal.category == refusals.SELECTOR_SYNTAX
    assert "families/protect/protect_users_assets.py:upload_ringtone" in refusal.sites


@pytest.mark.parametrize(
    ("message", "category"),
    [
        ("filename must be a string", refusals.JSON_VALIDITY),
        ("content_type must be a string", refusals.JSON_VALIDITY),
        ("content_type must be a MIME type", refusals.SPEC),
    ],
)
def test_ordinary_json_and_spec_errors_keep_their_categories(message, category):
    assert refusals.classify(message).category == category
