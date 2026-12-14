"""C1: optional-source status is actionable without upstream body disclosure."""

from unittest.mock import AsyncMock

import pytest

from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.devices import wifi_diagnosis as wifi


@pytest.mark.parametrize("status", [403, 500])
async def test_optional_failure_keeps_status_not_body(status):
    reasons = {}
    error = UniFiConnectionError("upstream-private-body", status=status)
    assert await wifi._optional(reasons, "rest/wlanconf", AsyncMock(side_effect=error)) is None
    assert (
        reasons["rest/wlanconf"]
        == f"UniFiConnectionError (HTTP {status}): optional source unavailable"
    )
    assert "upstream-private-body" not in reasons["rest/wlanconf"]


@pytest.mark.parametrize("status", [None, True, "403"])
async def test_optional_failure_without_integer_status_stays_body_free(status):
    reasons = {}
    error = UniFiConnectionError("upstream-private-body", status=status)
    await wifi._optional(reasons, "rest/wlanconf", AsyncMock(side_effect=error))
    assert reasons["rest/wlanconf"] == "UniFiConnectionError: optional source unavailable"


async def test_http_status_enum_is_preserved():
    from http import HTTPStatus

    reasons = {}
    error = UniFiConnectionError("upstream-private-body", status=HTTPStatus.FORBIDDEN)
    await wifi._optional(reasons, "rest/wlanconf", AsyncMock(side_effect=error))
    assert (
        reasons["rest/wlanconf"] == "UniFiConnectionError (HTTP 403): optional source unavailable"
    )
