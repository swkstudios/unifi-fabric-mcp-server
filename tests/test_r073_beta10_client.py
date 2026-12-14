"""Client error texts: the masked-element refusal and the 3xx redirect error.

* The masked-element refusal names all three causes, and its mask paths name a key only
  when the stored record uses that key name: any other key the caller wrote, at any
  depth, is shown as ``<key>``.
* Under ``UNIFI_REDACT_SECRETS`` a credential pair in a 3xx ``Location`` is masked before
  the redirect error is raised, and the rest of the message stays readable.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx

from unifi_fabric import refusals
from unifi_fabric.client import UniFiClient, UniFiConnectionError, keep_stored_secrets
from unifi_fabric.config import Settings
from unifi_fabric.redaction import REDACTION_MASK, mask_error_text

BASE = "https://api.ui.com"
STORED_SECRET = "synthetic-stored-secret-0001"
#: A secret a caller wrongly used as an object key (synthetic).
PLANTED_KEY = "syntheti" + "c-plante" + "d-key-00" + "01"
PLANTED_TOKEN = "synthetic-planted-token-0001"


class _Redacting:
    def __init__(self, redact: bool = True) -> None:
        self._settings = Settings(api_key="k" * 24, redact_secrets=redact)


def _refusal(body: Any, stored: Any) -> str:
    with pytest.raises(ValueError) as caught:
        keep_stored_secrets(_Redacting(), body, stored, body)
    return str(caught.value)


def _registered(text: str) -> bool:
    return any(r.id == "masked-element-unmatched" and r.matches(text) for r in refusals.REFUSALS)


# --- the masked-element refusal names every cause -------------------------------------------


@pytest.mark.parametrize(
    "stored",
    [
        {"peers": "a string where the caller passed a list"},
        {"peers": {"an": "object where the caller passed a list"}},
        {"peers": 7},
    ],
)
def test_the_refusal_names_a_stored_value_of_another_type(stored: Any) -> None:
    body = {"peers": [{"name": "edited", "private_key": REDACTION_MASK}]}
    text = _refusal(body, stored)
    assert _registered(text), text
    assert "none is stored there" in text
    assert "something of another type is stored there" in text
    assert "not identified by its id or _id" in text
    assert "No write was sent" in text
    assert mask_error_text(text) == text  # the error boundary leaves the sentence whole


# --- the mask paths never echo a key the caller invented ------------------------------------


def test_a_caller_key_the_stored_record_does_not_use_is_not_echoed() -> None:
    stored = {"peers": [{"name": "one", "private_key": STORED_SECRET}]}
    body = {"peers": [{"name": "edited", PLANTED_KEY: REDACTION_MASK}]}
    text = _refusal(body, stored)
    assert PLANTED_KEY not in text, text
    assert text.endswith("Mask paths: peers[0].<key>"), text
    assert STORED_SECRET not in text
    assert mask_error_text(text) == text


def test_a_caller_key_is_not_echoed_at_any_depth_or_position() -> None:
    stored = {"peers": [{"name": "one", "auth": {"private_key": STORED_SECRET}}]}
    body = {
        "peers": [
            {"name": "edited", "auth": {PLANTED_KEY: REDACTION_MASK}},
            {"name": "added", PLANTED_KEY: {"private_key": [REDACTION_MASK]}},
        ]
    }
    text = _refusal(body, stored)
    assert PLANTED_KEY not in text, text
    assert text.endswith("Mask paths: peers[0].auth.<key>, peers[1].<key>.private_key[0]"), text


def test_a_caller_key_under_a_stored_value_of_another_type_is_not_echoed() -> None:
    stored = {"tunnel": "a string where the caller passed an object"}
    body = {"tunnel": {PLANTED_KEY: [REDACTION_MASK]}}
    text = _refusal(body, stored)
    assert PLANTED_KEY not in text, text
    assert text.endswith("Mask paths: tunnel.<key>[0]"), text


def test_a_top_level_caller_key_is_not_echoed() -> None:
    body = {PLANTED_KEY: [REDACTION_MASK], "enabled": True}
    text = _refusal(body, {"enabled": False})
    assert PLANTED_KEY not in text, text
    assert text.endswith("Mask paths: <key>[0]"), text


@pytest.mark.parametrize(
    "key",
    [
        "hunter2secret",  # reads exactly like a field name
        "Tr0ub4dor_3",
        "s3cr3t_t0k3n_0001",
        "Bearer abc.def",
        "a" * 33,
        "pass/word",
        "9lives",
        "",
    ],
)
def test_no_shape_of_top_level_caller_key_is_echoed(key: str) -> None:
    # A secret used as a top-level key can look like any field name: only a key the
    # stored record itself uses is named.
    text = _refusal({key: [REDACTION_MASK], "enabled": True}, {"enabled": False})
    assert text.endswith("Mask paths: <key>[0]"), text
    if key:
        assert key not in text, text
    assert "A key the stored record does not use is shown as <key>." in text
    assert mask_error_text(text) == text


def test_a_field_the_stored_record_does_not_hold_is_shown_by_position() -> None:
    # An absent list: its name is the caller's text, so the path gives the positions.
    body = {"peers": [{"name": "one", "keys": [REDACTION_MASK]}, [REDACTION_MASK]]}
    text = _refusal(body, {"enabled": False})
    assert text.endswith("Mask paths: <key>[0].<key>[0], <key>[1][0]"), text
    assert "peers" not in text and "keys" not in text


def test_the_placeholder_note_appears_only_when_a_key_was_withheld() -> None:
    stored = {"peers": [{"name": "one", "private_key": STORED_SECRET}]}
    body = {"peers": [{"name": "edited", "private_key": REDACTION_MASK}]}
    text = _refusal(body, stored)
    assert text.endswith("No write was sent. Mask paths: peers[0].private_key"), text
    assert "<key>" not in text


def test_two_caller_keys_at_one_place_are_listed_once() -> None:
    stored = {"peers": [{"name": "one", "private_key": STORED_SECRET}]}
    body = {
        "peers": [
            {"name": "edited", PLANTED_KEY: REDACTION_MASK, PLANTED_KEY + "-b": REDACTION_MASK}
        ]
    }
    text = _refusal(body, stored)
    assert PLANTED_KEY not in text, text
    assert text.endswith("Mask paths: peers[0].<key>"), text


def test_key_names_the_stored_record_uses_stay_readable() -> None:
    stored = {
        "peers": [
            {"name": "one", "tunnel": {"auth": {"x_private_key": STORED_SECRET}}},
            {"name": "two", "tunnel": {"auth": {"x_private_key": STORED_SECRET}}},
        ]
    }
    body = {
        "peers": [
            {"name": "edited", "tunnel": {"auth": {"x_private_key": REDACTION_MASK}}},
            {"name": "added", "tunnel": {"auth": {"x_private_key": REDACTION_MASK}}},
        ]
    }
    text = _refusal(body, stored)
    assert text.endswith(
        "Mask paths: peers[0].tunnel.auth.x_private_key, peers[1].tunnel.auth.x_private_key"
    ), text


def test_a_restored_field_is_still_reported_by_its_own_path() -> None:
    # The restore itself is unchanged: a matched element keeps its stored value.
    stored = {"peers": [{"id": "p1", "private_key": STORED_SECRET}]}
    body = {"peers": [{"id": "p1", "private_key": REDACTION_MASK}]}
    out = keep_stored_secrets(_Redacting(), body, stored, body)
    assert out == {"peers": [{"id": "p1", "private_key": STORED_SECRET}]}


# --- a credential in a 3xx Location is masked under the opt-in ------------------------------


def _client(*, redact: bool) -> UniFiClient:
    return UniFiClient(Settings(api_key="sk-redirect-test", redact_secrets=redact))


@pytest.mark.parametrize("pair", ["access_token", "token", "password", "api_key"])
@respx.mock
async def test_a_credential_in_the_location_is_masked_under_redaction(pair: str) -> None:
    location = f"{BASE}/login?next=/v1/hosts&{pair}={PLANTED_TOKEN}"
    respx.get(f"{BASE}/v1/hosts").mock(
        return_value=httpx.Response(302, headers={"Location": location})
    )
    with pytest.raises(UniFiConnectionError) as caught:
        await _client(redact=True).get("/v1/hosts")
    text = str(caught.value)
    assert PLANTED_TOKEN not in text, text
    assert f"HTTP 302 redirect from GET /v1/hosts to {BASE}/login?next=/v1/hosts&" in text
    assert REDACTION_MASK in text
    # Only the Location is masked: the reason and the remedy still reach the caller.
    assert "redirects are not followed, so the request did not complete" in text
    assert "Check UNIFI_API_BASE_URL" in text


@respx.mock
async def test_a_location_without_a_credential_is_shown_whole_under_redaction() -> None:
    respx.get(f"{BASE}/v1/hosts").mock(
        return_value=httpx.Response(307, headers={"Location": f"{BASE}/elsewhere?page=2"})
    )
    with pytest.raises(UniFiConnectionError) as caught:
        await _client(redact=True).get("/v1/hosts")
    assert f"to {BASE}/elsewhere?page=2: redirects are not followed" in str(caught.value)


@respx.mock
async def test_the_location_is_passed_through_with_redaction_off() -> None:
    # UNIFI_REDACT_SECRETS is opt-in: off, upstream text is shown as received.
    location = f"{BASE}/login?token={PLANTED_TOKEN}"
    respx.get(f"{BASE}/v1/hosts").mock(
        return_value=httpx.Response(302, headers={"Location": location})
    )
    with pytest.raises(UniFiConnectionError) as caught:
        await _client(redact=False).get("/v1/hosts")
    assert f"to {location}: redirects are not followed" in str(caught.value)
