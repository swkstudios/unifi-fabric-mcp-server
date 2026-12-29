import pytest

from unifi_fabric.shared_shapes._collection_completeness import (
    complete_classic_rows,
    complete_connected_rows,
    connected_page_boundary,
    connected_page_total,
)


@pytest.mark.parametrize(
    "reader",
    [complete_classic_rows, complete_connected_rows],
)
def test_complete_collection_reconciles_nested_totals_and_next_offset(reader):
    rows = [{"id": "fixture-record"}]
    meta = {"rc": "ok", "pagination": {"totalCount": 1}}
    result = {"data": rows, "totalCount": 1, "meta": meta}
    assert reader(result) == rows
    meta["pagination"]["totalCount"] = 2
    with pytest.raises(ValueError, match="incomplete"):
        reader(result)
    meta["pagination"] = {"totalCount": 1, "nextOffset": 1}
    with pytest.raises(ValueError, match="incomplete"):
        reader(result)


@pytest.mark.parametrize("field_value", [True, None, "1", 2])
def test_classic_collection_requires_all_declared_counts_to_match(field_value):
    rows = [{"_id": "fixture-record"}]
    result = {"data": rows, "count": 1, "meta": {"rc": "ok", "count": 1}}
    assert complete_classic_rows(result) == rows
    for holder in (result, result["meta"]):
        holder["count"] = field_value
        with pytest.raises(ValueError, match="incomplete"):
            complete_classic_rows(result)
        holder["count"] = 1


def test_connected_pages_reconcile_all_declared_totals():
    assert connected_page_total({"totalCount": 2}, None, 1) == 2
    assert connected_page_total({"pagination": {"totalCount": 2}}, 2, 2) == 2
    with pytest.raises(ValueError, match="contradictory"):
        connected_page_total({"totalCount": 2, "meta": {"total": 3}}, 2, 2)


def test_connected_page_boundaries_reconcile_offset_and_terminal_evidence():
    assert connected_page_boundary(
        {"offset": 0, "pagination": {"nextOffset": 1, "hasMore": True}},
        None,
        0,
        1,
    ) == (None, True)
    assert connected_page_boundary({"offset": 1, "has_more": False}, None, 1, 1) == (None, False)
    assert connected_page_boundary({"offset": 1, "nextOffset": None}, None, 1, 1) == (None, False)
    with pytest.raises(ValueError, match="contradictory"):
        connected_page_boundary({"offset": 0, "hasMore": False}, None, 1, 1)
    with pytest.raises(ValueError, match="contradictory"):
        connected_page_boundary({"nextOffset": 1, "meta": {"hasMore": False}}, None, 0, 1)


def test_connected_admission_rejects_conflicting_alternate_total():
    response = {"data": [{"id": "fixture-record"}], "totalCount": 1}
    response["pagination"] = {"total_element_count": 1}
    assert complete_connected_rows(response) == response["data"]
    response["pagination"]["total_element_count"] = 2
    with pytest.raises(ValueError, match="incomplete"):
        complete_connected_rows(response)


def test_completed_connected_drain_keeps_native_continuation_without_using_it_as_status():
    rows = [{"id": "fixture-first"}, {"id": "fixture-second"}]
    result = {
        "data": rows,
        "totalCount": 2,
        "count": 1,
        "meta": {"pagination": {"hasMore": True, "nextOffset": 1}},
        "_drainComplete": True,
    }
    assert complete_connected_rows(result) == rows
    with pytest.raises(ValueError, match="incomplete"):
        complete_connected_rows(result, client_drain=False)
    result["_wrapperFields"] = {"_drainComplete": False}
    with pytest.raises(ValueError, match="incomplete"):
        complete_connected_rows(result)


@pytest.mark.asyncio
async def test_integration_offset_drains_when_total_count_grows_or_shrinks():
    """Non-site Integration offset lists accept live totalCount drift between pages."""
    import httpx
    import respx

    from unifi_fabric.client import UniFiClient
    from unifi_fabric.config import Settings
    from unifi_fabric.shared_shapes._pagination import collect_offset

    host = "AABBCCDDEEFF:1"
    site = "00000000-0000-4000-8000-0000000000a1"
    path = f"/v1/connector/consoles/{host}/proxy/network/integration/v1/sites/{site}/vouchers"
    url = f"https://api.ui.com{path}"

    # Scenario A: totalCount grows 4 -> 5 between page 1 and page 2 (with limit=2)
    def _growing_pages(req: httpx.Request) -> httpx.Response:
        offset = int(req.url.params.get("offset", "0"))
        limit = int(req.url.params.get("limit", "2"))
        if offset == 0:
            rows = [{"id": "v0"}, {"id": "v1"}][:limit]
            return httpx.Response(
                200, json={"data": rows, "offset": 0, "count": len(rows), "totalCount": 4}
            )
        if offset == 2:
            rows = [{"id": "v2"}, {"id": "v3"}][:limit]
            return httpx.Response(
                200, json={"data": rows, "offset": 2, "count": len(rows), "totalCount": 5}
            )
        if offset == 4:
            rows = [{"id": "v4"}][:limit]
            return httpx.Response(
                200, json={"data": rows, "offset": 4, "count": len(rows), "totalCount": 5}
            )
        return httpx.Response(200, json={"data": [], "offset": offset, "count": 0, "totalCount": 5})

    client = UniFiClient(Settings(api_key="k" * 24))
    try:
        with respx.mock(assert_all_called=False) as router:
            router.get(url).mock(side_effect=_growing_pages)
            # 1. UniFiClient.paginate_offset full drain
            drained = await client.paginate_offset(path, page_size=2)
            assert [r["id"] for r in drained] == ["v0", "v1", "v2", "v3", "v4"]

            # 2. collect_offset full drain
            collected = await collect_offset(client, path, page_size=2)
            assert collected["incomplete"] is False
            assert [r["id"] for r in collected["items"]] == ["v0", "v1", "v2", "v3", "v4"]

            # 3. collect_offset with limit set (exercises probe boundary across total drift)
            window = await collect_offset(client, path, page_size=2, limit=2)
            assert window["incomplete"] is False
            assert [r["id"] for r in window["items"]] == ["v0", "v1"]
            assert window["nextOffset"] == 2
    finally:
        await client.close()

    # Scenario B: totalCount shrinks 4 -> 3 between page 1 and page 2
    def _shrinking_pages(req: httpx.Request) -> httpx.Response:
        offset = int(req.url.params.get("offset", "0"))
        limit = int(req.url.params.get("limit", "2"))
        if offset == 0:
            rows = [{"id": "v0"}, {"id": "v1"}][:limit]
            return httpx.Response(
                200, json={"data": rows, "offset": 0, "count": len(rows), "totalCount": 4}
            )
        if offset == 2:
            rows = [{"id": "v2"}][:limit]
            return httpx.Response(
                200, json={"data": rows, "offset": 2, "count": len(rows), "totalCount": 3}
            )
        return httpx.Response(200, json={"data": [], "offset": offset, "count": 0, "totalCount": 3})

    client = UniFiClient(Settings(api_key="k" * 24))
    try:
        with respx.mock(assert_all_called=False) as router:
            router.get(url).mock(side_effect=_shrinking_pages)
            drained = await client.paginate_offset(path, page_size=2)
            assert [r["id"] for r in drained] == ["v0", "v1", "v2"]

            collected = await collect_offset(client, path, page_size=2)
            assert collected["incomplete"] is False
            assert [r["id"] for r in collected["items"]] == ["v0", "v1", "v2"]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_integration_offset_still_rejects_site_client_drift_and_intra_page_contradiction():
    """Site pages, connected-client pages, and intra-page total contradictions still fail."""
    import httpx
    import respx

    from unifi_fabric.client import PaginationAbortedError, UniFiClient
    from unifi_fabric.config import Settings
    from unifi_fabric.shared_shapes._pagination import collect_offset

    host = "AABBCCDDEEFF:1"
    site = "00000000-0000-4000-8000-0000000000a1"
    sites_path = f"/v1/connector/consoles/{host}/proxy/network/integration/v1/sites"
    clients_path = (
        f"/v1/connector/consoles/{host}/proxy/network/integration/v1/sites/{site}/clients"
    )
    vouchers_path = (
        f"/v1/connector/consoles/{host}/proxy/network/integration/v1/sites/{site}/vouchers"
    )

    def _drifting_rows(prefix: str):
        def _handler(req: httpx.Request) -> httpx.Response:
            offset = int(req.url.params.get("offset", "0"))
            if offset == 0:
                return httpx.Response(
                    200,
                    json={
                        "data": [{"id": f"{prefix}-0"}],
                        "offset": 0,
                        "count": 1,
                        "totalCount": 2,
                    },
                )
            return httpx.Response(
                200,
                json={"data": [{"id": f"{prefix}-1"}], "offset": 1, "count": 1, "totalCount": 3},
            )

        return _handler

    def _intra_page_conflict(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": [{"id": "v0"}],
                "offset": 0,
                "count": 1,
                "totalCount": 2,
                "meta": {"total": 3},
            },
        )

    client = UniFiClient(Settings(api_key="k" * 24))
    try:
        with respx.mock(assert_all_called=False) as router:
            router.get(f"https://api.ui.com{sites_path}").mock(side_effect=_drifting_rows("s"))
            router.get(f"https://api.ui.com{clients_path}").mock(side_effect=_drifting_rows("c"))
            router.get(f"https://api.ui.com{vouchers_path}").mock(side_effect=_intra_page_conflict)

            # Site pages still reject cross-page total drift
            with pytest.raises(PaginationAbortedError, match="contradictory"):
                await client.paginate_offset(sites_path, page_size=1)
            sites_c = await collect_offset(client, sites_path, page_size=1)
            assert sites_c["incomplete"] is True

            # Connected-client pages still reject cross-page total drift
            with pytest.raises(PaginationAbortedError, match="contradictory"):
                await client.paginate_offset(clients_path, page_size=1)
            clients_c = await collect_offset(client, clients_path, page_size=1)
            assert clients_c["incomplete"] is True

            # Non-site integration pages still reject intra-page contradictory totals
            with pytest.raises(PaginationAbortedError, match="contradictory"):
                await client.paginate_offset(vouchers_path, page_size=1)
            vouchers_c = await collect_offset(client, vouchers_path, page_size=1)
            assert vouchers_c["incomplete"] is True
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_integration_offset_empty_page_when_total_shrinks_past_offset():
    """Live totalCount shrinking past offset (5 -> 5 -> empty page totalCount=3) drains cleanly."""
    import httpx
    import respx

    from unifi_fabric.client import PaginationAbortedError, UniFiClient
    from unifi_fabric.config import Settings
    from unifi_fabric.shared_shapes._collection_completeness import offset_page_boundary
    from unifi_fabric.shared_shapes._pagination import collect_offset

    host = "AABBCCDDEEFF:1"
    site = "00000000-0000-4000-8000-0000000000a1"
    path = f"/v1/connector/consoles/{host}/proxy/network/integration/v1/sites/{site}/vouchers"
    url = f"https://api.ui.com{path}"

    def _shrunk_to_empty(req: httpx.Request) -> httpx.Response:
        offset = int(req.url.params.get("offset", "0"))
        limit = int(req.url.params.get("limit", "2"))
        if offset == 0:
            rows = [{"id": "v0"}, {"id": "v1"}][:limit]
            return httpx.Response(
                200,
                json={
                    "data": rows,
                    "offset": 0,
                    "count": len(rows),
                    "totalCount": 5,
                    "hasMore": True,
                },
            )
        if offset == 2:
            rows = [{"id": "v2"}, {"id": "v3"}][:limit]
            return httpx.Response(
                200,
                json={
                    "data": rows,
                    "offset": 2,
                    "count": len(rows),
                    "totalCount": 5,
                    "hasMore": True,
                },
            )
        # 2 items expired mid-read: empty page at offset=4 with totalCount=3
        return httpx.Response(
            200,
            json={"data": [], "offset": 4, "count": 0, "totalCount": 3, "hasMore": False},
        )

    client = UniFiClient(Settings(api_key="k" * 24))
    try:
        with respx.mock(assert_all_called=False) as router:
            router.get(url).mock(side_effect=_shrunk_to_empty)
            drained = await client.paginate_offset(path, page_size=2)
            assert [r["id"] for r in drained] == ["v0", "v1", "v2", "v3"]

            collected = await collect_offset(client, path, page_size=2)
            assert collected["incomplete"] is False
            assert [r["id"] for r in collected["items"]] == ["v0", "v1", "v2", "v3"]
    finally:
        await client.close()

    # Windowed limit=2 check when list shrinks to totalCount=1 before offset=2
    def _shrunk_on_probe(req: httpx.Request) -> httpx.Response:
        offset = int(req.url.params.get("offset", "0"))
        if offset == 0:
            return httpx.Response(
                200,
                json={
                    "data": [{"id": "v0"}, {"id": "v1"}],
                    "offset": 0,
                    "count": 2,
                    "totalCount": 5,
                },
            )
        return httpx.Response(
            200,
            json={"data": [], "offset": offset, "count": 0, "totalCount": 1},
        )

    client = UniFiClient(Settings(api_key="k" * 24))
    try:
        with respx.mock(assert_all_called=False) as router:
            router.get(url).mock(side_effect=_shrunk_on_probe)
            window = await collect_offset(client, path, page_size=2, limit=2)
            assert window["incomplete"] is False
            assert [r["id"] for r in window["items"]] == ["v0", "v1"]
            assert window["nextOffset"] is None
    finally:
        await client.close()

    # Negative guards: empty page still claiming total > offset or missing total STILL fails
    _, _, err_gt = offset_page_boundary(
        {"offset": 4, "count": 0, "totalCount": 5},
        5,
        4,
        0,
        expected_rows=True,
        label="integration page",
        stable_total=False,
    )
    assert err_gt is not None and "empty after an affirmative continuation" in err_gt

    _, _, err_missing = offset_page_boundary(
        {"offset": 4, "count": 0},
        None,
        4,
        0,
        expected_rows=True,
        label="integration page",
        stable_total=False,
    )
    assert err_missing is not None and "empty after an affirmative continuation" in err_missing

    # stable_total=True STILL rejects the shrink
    _, _, err_strict = offset_page_boundary(
        {"offset": 4, "count": 0, "totalCount": 3},
        5,
        4,
        0,
        expected_rows=True,
        label="site page",
        stable_total=True,
    )
    assert err_strict is not None

    # End-to-end: empty page still claiming totalCount=5 fails paginate_offset and collect_offset
    def _empty_but_total_gt_offset(req: httpx.Request) -> httpx.Response:
        offset = int(req.url.params.get("offset", "0"))
        if offset == 0:
            return httpx.Response(
                200,
                json={
                    "data": [{"id": "v0"}, {"id": "v1"}],
                    "offset": 0,
                    "count": 2,
                    "totalCount": 5,
                    "hasMore": True,
                },
            )
        return httpx.Response(
            200,
            json={"data": [], "offset": offset, "count": 0, "totalCount": 5},
        )

    client = UniFiClient(Settings(api_key="k" * 24))
    try:
        with respx.mock(assert_all_called=False) as router:
            router.get(url).mock(side_effect=_empty_but_total_gt_offset)
            with pytest.raises(
                PaginationAbortedError, match="empty after an affirmative continuation"
            ):
                await client.paginate_offset(path, page_size=2)
            bad = await collect_offset(client, path, page_size=2)
            assert bad["incomplete"] is True
    finally:
        await client.close()
