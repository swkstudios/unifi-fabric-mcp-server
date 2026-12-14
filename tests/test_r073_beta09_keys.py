"""Per-key failures of the multi-key helpers render through the shared ``key_error`` path.

``fan_out_scopes`` and ``first_success`` report each failed key's exception. They must
render it as :func:`unifi_fabric.shared_shapes._keys.key_error` does (through
``upstream_error_text``), so a response body an exception carries has its credential
fields masked under ``UNIFI_REDACT_SECRETS``, exactly like every other per-key error.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from unifi_fabric import client as client_module
from unifi_fabric.shared_shapes import _keys

SENTINEL = "synthetic-per-key-SENTINEL"
BODY = json.dumps({"x_passphrase": SENTINEL})
SCOPES: list[tuple[str | None, Any]] = [("alpha", "key-a"), ("beta", "key-b")]


def _failure() -> Exception:
    return client_module.UniFiConnectionError(f"GET /v1/hosts: HTTP 500 {BODY}")


async def _alpha_fails(key: Any) -> str:
    if key == "key-a":
        raise _failure()
    return "ok"


async def _every_key_fails(_key: Any) -> str:
    raise _failure()


def _multi_key_client() -> Any:
    keys = {"alpha": "key-a", "beta": "key-b"}
    return SimpleNamespace(
        list_key_labels=lambda: list(keys), get_key_by_label=lambda label: keys[label]
    )


async def test_fan_out_scopes_masks_a_failed_keys_body(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    results, errors, multi = await _keys.fan_out_scopes(SCOPES, _alpha_fails)
    assert multi and results == [("beta", "ok")]
    assert errors == [_keys.key_error("alpha", _failure())]
    assert errors[0].startswith("alpha: GET /v1/hosts: HTTP 500 ")
    assert SENTINEL not in errors[0] and "REDACTED" in errors[0]


async def test_fan_out_scopes_masks_every_body_when_all_keys_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    with pytest.raises(RuntimeError) as caught:
        await _keys.fan_out_scopes(SCOPES, _every_key_fails)
    text = str(caught.value)
    assert text.startswith("All 2 API keys failed: alpha: GET /v1/hosts: HTTP 500 ")
    assert SENTINEL not in text and text.count("REDACTED") == 2


async def test_first_success_masks_every_body_when_no_key_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    with pytest.raises(RuntimeError) as caught:
        await _keys.first_success(_multi_key_client(), None, _every_key_fails)
    text = str(caught.value)
    assert text.startswith("No configured API key could serve this request (alpha: GET /v1/hosts")
    assert SENTINEL not in text and text.count("REDACTED") == 2


async def test_with_redaction_off_the_per_key_text_is_the_exception_text() -> None:
    _results, errors, _multi = await _keys.fan_out_scopes(SCOPES, _alpha_fails)
    assert errors == [f"alpha: {_failure()}"]
    with pytest.raises(RuntimeError) as caught:
        await _keys.first_success(_multi_key_client(), None, _every_key_fails)
    assert str(caught.value) == (
        f"No configured API key could serve this request (alpha: {_failure()}; beta: {_failure()})"
    )
