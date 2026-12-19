"""``get_api_key_access``: ``GET /v1/whoami`` passed through per API key.

The body is synthetic, shaped from the Site Manager v1.0.0 ``whoami`` response schema.
"""

from __future__ import annotations

import copy

import httpx
import pytest
import respx

from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.families.site_manager.site_manager import get_api_key_access
from unifi_fabric.redaction import redact_credentials

WHOAMI = "https://api.ui.com/v1/whoami"


def _body(label: str) -> dict:
    return {
        "data": {
            "key": {"id": f"display-{label}", "type": "SITE_MANAGER", "expiresAt": None},
            "principal": {"orgId": None, "userId": f"user-{label}"},
            "grants": {
                "appScope": ["network"],
                "hosts": {"wildcard": True, "count": 0},
                "scope": ["read"],
                "subscriberGroups": {"wildcard": False, "count": 0},
            },
            "keyGrants": [],
            "reach": [{"surface": "carrier", "allowed": False, "reason": "not granted"}],
        },
        "httpStatusCode": 200,
        "traceId": f"trace-{label}",
    }


def _answer(failing: dict[str, int] | None = None):
    def handler(req: httpx.Request) -> httpx.Response:
        label = req.headers["x-api-key"].removeprefix("k-")
        status = (failing or {}).get(label)
        if status:
            code = {401: "unauthorized", 429: "rate_limit"}[status]
            error = {"code": code, "message": f"reason-{label}"}
            return httpx.Response(status, json=error, headers={"Retry-After": "1"})
        return httpx.Response(200, json=_body(label))

    return handler


@pytest.mark.parametrize("key_label", [None, "default"])
async def test_single_key_returns_body_unchanged(key_label):
    client = UniFiClient(Settings(api_key="k-default"))
    label = client.list_key_labels()[0] if key_label else None
    with respx.mock:
        respx.get(WHOAMI).mock(side_effect=_answer())
        assert await get_api_key_access(client, key_label=label) == _body("default")


async def test_every_configured_key_is_reported(multikey_client):
    with respx.mock:
        respx.get(WHOAMI).mock(side_effect=_answer())
        result = await get_api_key_access(multikey_client)
    assert result == {
        "data": [
            {**_body("alpha")["data"], "_keyLabel": "alpha"},
            {**_body("beta")["data"], "_keyLabel": "beta"},
        ],
        "byKey": {"alpha": _body("alpha"), "beta": _body("beta")},
        "_key_labels": ["alpha", "beta"],
    }


async def test_key_label_reads_only_that_key(multikey_client):
    with respx.mock:
        route = respx.get(WHOAMI).mock(side_effect=_answer())
        result = await get_api_key_access(multikey_client, key_label="beta")
    assert result == {**_body("beta"), "_key_labels": ["beta"]}
    assert route.call_count == 1


async def test_unknown_key_label_sends_no_request(multikey_client):
    with respx.mock(assert_all_called=False):
        route = respx.get(WHOAMI)
        with pytest.raises(ValueError, match="nope"):
            await get_api_key_access(multikey_client, key_label="nope")
    assert not route.called


@pytest.mark.parametrize("status", [401, 429])
async def test_failing_key_is_reported_beside_the_others(multikey_client, status):
    with respx.mock:
        respx.get(WHOAMI).mock(side_effect=_answer({"alpha": status}))
        result = await get_api_key_access(multikey_client)
    assert result["byKey"] == {"beta": _body("beta")}
    assert result["_key_labels"] == ["beta"]
    assert len(result["errors"]) == 1
    assert result["errors"][0].startswith("alpha: ")
    assert "reason-alpha" in result["errors"][0]


async def test_all_keys_failing_raises_every_reason(multikey_client):
    with respx.mock:
        respx.get(WHOAMI).mock(side_effect=_answer({"alpha": 401, "beta": 429}))
        with pytest.raises(RuntimeError) as caught:
            await get_api_key_access(multikey_client)
    assert "reason-alpha" in str(caught.value)
    assert "reason-beta" in str(caught.value)


@pytest.mark.parametrize("status", [401, 429])
async def test_one_key_error_carries_the_upstream_reason(status):
    client = UniFiClient(Settings(api_key="k-default"))
    with respx.mock:
        respx.get(WHOAMI).mock(side_effect=_answer({"default": status}))
        with pytest.raises(Exception, match="reason-default"):
            await get_api_key_access(client)


def test_redaction_leaves_the_key_metadata():
    body = _body("default")
    assert redact_credentials(copy.deepcopy(body)) == body
