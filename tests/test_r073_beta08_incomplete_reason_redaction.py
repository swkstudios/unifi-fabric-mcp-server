"""list_all_clients' incompleteReason renders upstream host and site names through the
redaction helper (upstream_error_value), so UNIFI_REDACT_SECRETS masks a credential pair an
upstream name carries; with redaction off the names stay verbatim."""

from __future__ import annotations

from typing import Any

import pytest

from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.families.site_manager import aggregation
from unifi_fabric.registry import FetchedRecords

HOST_ID = "0000000000000000000000000000000000000000000000000000000000AA0001:0000000001"
SITE_ID = "00000000-0000-4000-8000-0000000000a1"
SECRET = "synthetic-hunter2"
HOST_NAME = f"edge password={SECRET}"
SITE_NAME = f"branch token={SECRET}"


class Registry:
    def __init__(self, client: UniFiClient) -> None:
        self._client = client

    async def get_ea_sites(self, *, key: Any = None) -> list[dict[str, Any]]:
        return [{"hostId": HOST_ID, "siteId": "site-a"}]

    async def get_hosts(self, *, key: Any = None) -> list[dict[str, Any]]:
        return [{"id": HOST_ID, "reportedState": {"hostname": HOST_NAME}}]

    async def get_sites(self, host_id: str, *, key: Any = None) -> FetchedRecords:
        assert host_id == HOST_ID
        return FetchedRecords([{"id": SITE_ID, "name": SITE_NAME}], "page cap reached")


@pytest.fixture
def capped_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    async def collect_offset(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "items": [],
            "incomplete": True,
            "incompleteReason": "page cap reached",
            "envelope": {},
        }

    monkeypatch.setattr(aggregation, "collect_offset", collect_offset)


@pytest.mark.usefixtures("capped_clients")
async def test_incomplete_reason_masks_upstream_names_under_redaction() -> None:
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=True))
    result = await aggregation._list_all_clients_fleet(client, Registry(client))
    reason = result["incompleteReason"]
    assert result["incomplete"] is True
    # Both interpolation sites: the console's capped site list and the site's capped drain.
    assert "site list: page cap reached" in reason
    assert reason.count("page cap reached") == 2
    assert SECRET not in reason, reason
    assert HOST_ID in reason


@pytest.mark.usefixtures("capped_clients")
async def test_incomplete_reason_keeps_upstream_names_without_redaction() -> None:
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=False))
    result = await aggregation._list_all_clients_fleet(client, Registry(client))
    reason = result["incompleteReason"]
    assert f"{HOST_ID} ({HOST_NAME}) site list: page cap reached" in reason
    assert f"{HOST_ID}/{SITE_NAME}: page cap reached" in reason
