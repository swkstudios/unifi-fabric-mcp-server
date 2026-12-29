"""Pagination T23/T24 and repeated-total evidence regressions; synthetic upstreams only."""

from types import SimpleNamespace
from typing import Any

import pytest

from unifi_fabric._paging_identity import PageHistory, page_stop, record_identity
from unifi_fabric.client import PaginationAbortedError, UniFiClient, UniFiConnectionError
from unifi_fabric.config import Settings
from unifi_fabric.shared_shapes._pagination import collect_batch, collect_offset


@pytest.mark.parametrize("adapter", ["client", "batch", "collect"])
@pytest.mark.parametrize("case", ["identity", "total", "no-id", "minimum", "overlap"])
async def test_t23_identity_repeat_or_contiguous_control(adapter, case):
    calls = []
    first = []

    async def get(path, *, key=None, params):
        nonlocal first
        calls.append(dict(params))
        offset = params.get("offset", 0)
        if case in {"identity", "total", "no-id"}:
            assert len(calls) <= 3
            data = [
                {"live": len(calls), **({"id": i} if case != "no-id" else {})} for i in range(250)
            ]
        elif case == "minimum":
            data = [{"id": i} for i in range(offset, min(offset + 500, 1200))]
        else:
            pages = {0: [0, 1, 2], 3: [2, 3, 4], 6: []}
            data = [{"id": i} for i in pages[offset]]
        if len(calls) == 1:
            first = data
        return {"data": data, **({"totalCount": 1000} if case == "total" else {})}

    if adapter == "client":
        client = UniFiClient(Settings(api_key="synthetic-identity-regression"))
        client.get = get
        if case in {"total", "no-id"}:
            with pytest.raises(PaginationAbortedError) as error:
                await client.paginate_offset("/synthetic", page_size=200)
            records = error.value.items
            assert error.value.total_count == (1000 if case == "total" else None)
            assert ("1000" if case == "total" else "no id, _id or uuid") in str(error.value)
        else:
            records = await client.paginate_offset("/synthetic", page_size=200)
    else:
        if adapter == "batch":
            result = await collect_batch(
                lambda c: get("/synthetic", params=c), requested=None, family="offset"
            )
        else:
            result = await collect_offset(
                SimpleNamespace(get=get, paginate_max_pages=None), "/synthetic"
            )
        records = result["items"]
        assert result["incomplete"] is (case in {"total", "no-id"})
        assert result["totalCount"] == (1000 if case == "total" else None)
        if result["incomplete"]:
            assert result.get("nextOffset") is None
            assert ("1000" if case == "total" else "no id, _id or uuid") in result[
                "incompleteReason"
            ]
    expected = 1200 if case == "minimum" else 5 if case == "overlap" else 250
    assert len(records) == expected
    if case in {"identity", "total", "no-id"}:
        assert len(calls) == 2
        assert records == first
    else:
        assert [row["id"] for row in records] == list(range(expected))


async def test_t24_offset_prefix_repeat_has_no_continuation():
    calls = []

    async def fetch(controls):
        calls.append(controls)
        assert len(calls) <= 2
        return {"data": [{"id": i} for i in range(controls["limit"])]}

    result = await collect_batch(fetch, requested=300, known_max=200, family="offset")
    # The exact requests: the first page at the route maximum (no offset is sent for 0),
    # then the 100-record remainder from offset 200 (PAGING-CONTINUITY), which repeats
    # records 0-99.
    assert calls == [{"limit": 200}, {"offset": 200, "limit": 100}]
    assert result["items"] == [{"id": i} for i in range(200)]
    assert result["incomplete"]
    assert result["nextOffset"] is None
    assert result["incompleteReason"] == (
        "page 2 at offset 200 returned the records already returned at offsets 0-99: "
        "the upstream ignores offset, so records past the first page cannot be reached "
        "by paging (200 of 300 requested records gathered)"
    )


async def test_t24_collect_offset_prefix_repeat_returns_records_once():
    calls = []

    async def get(path, *, key=None, params=None):
        calls.append(dict(params))
        assert len(calls) <= 2
        return {"data": [{"id": i} for i in range(params["limit"])], "totalCount": 1000}

    client = SimpleNamespace(get=get, paginate_max_pages=None)
    result = await collect_offset(client, "/synthetic", limit=300)
    ids = [row["id"] for row in result["items"]]
    assert ids == list(range(200))
    assert len(set(ids)) == len(ids)
    assert len(calls) == 2
    assert [call["limit"] for call in calls] == [200, 100]
    assert result["incomplete"]
    assert result["totalCount"] == 1000
    assert result["nextOffset"] is None
    assert result["incompleteReason"].startswith(
        "page 2 at offset 200 returned the records already returned at offsets 0-99: "
        "the upstream ignores offset, so records past the first page cannot be reached "
        "by paging (200 of 300 requested records gathered)"
    )


async def test_t24_paginate_offset_repeat_raises_with_records_once():
    calls = []

    async def get(path, *, key=None, params=None):
        calls.append(dict(params))
        assert len(calls) <= 2
        return {"data": [{"id": i} for i in range(params["limit"])], "totalCount": 300}

    client = UniFiClient(Settings(api_key="synthetic-identity-regression"))
    client.get = get
    with pytest.raises(PaginationAbortedError) as error:
        await client.paginate_offset("/synthetic", page_size=200)
    ids = [row["id"] for row in error.value.items]
    assert ids == list(range(200))
    assert len(set(ids)) == len(ids)
    assert len(calls) == 2
    assert error.value.total_count == 300
    assert "page 2 at offset 200 returned the records already returned at offsets 0-199" in str(
        error.value
    )


@pytest.mark.parametrize("family", ["offset", "cursor", "carrier", "links", "number"])
@pytest.mark.parametrize("evidence", ["total", "continuation", "reached", "none"])
async def test_repeated_oversized_collection_requires_no_outstanding_evidence(family, evidence):
    calls = []
    rows = [{"id": i} for i in range(3)]

    async def fetch(controls):
        calls.append(controls)
        assert len(calls) <= 3
        response = {"data": rows}
        if evidence in {"total", "reached"}:
            response["totalCount"] = 8 if evidence == "total" else 3
        if evidence == "continuation":
            if family == "cursor":
                response["nextToken"] = str(len(calls))
            elif family == "carrier":
                response["meta"] = {"hasMore": True, "nextCursor": str(len(calls))}
            elif family == "links":
                response["links"] = {"next": "/synthetic?page=3&pageSize=2"}
            elif family == "number":
                response["total_page_count"] = 8
            else:
                response["totalCount"] = 8
        elif family in {"cursor", "carrier", "links"} and evidence != "reached":
            # The first nonterminal page allows the second oversized page to prove
            # unpaged completion only when its continuation becomes terminal.
            if family == "cursor":
                response["nextToken"] = "next" if len(calls) == 1 else None
            elif family == "carrier":
                response["meta"] = {
                    "hasMore": len(calls) == 1,
                    "nextCursor": "next" if len(calls) == 1 else None,
                }
            else:
                response["links"] = {
                    "next": "/synthetic?page=2&pageSize=2" if len(calls) == 1 else None
                }
        return response

    result = await collect_batch(fetch, requested=None, default_size=2, family=family)
    assert result["items"] == rows
    assert result["incomplete"] is (evidence in {"total", "continuation"})
    assert result["totalCount"] == (
        8
        if evidence == "total" or (evidence == "continuation" and family == "offset")
        else 3
        if evidence == "reached"
        else None
    )
    if result["incomplete"]:
        assert result.get("nextOffset") is None
        assert result.get("nextPage") is None
        assert result.get("nextToken") is None
        assert result.get("nextCursor") is None
        # REPEATED-OVERSIZED-TOTAL: the reason names the exact outstanding evidence, as
        # "although it declared <field> ..." or "although its continuation <field> is still
        # non-terminal".
        suffix = (
            " although it declared totalCount 8 (3 of 8 records gathered)"
            if evidence == "total" or family == "offset"
            else {
                "cursor": " although its continuation nextToken is still non-terminal",
                "carrier": (
                    " although its continuation meta.hasMore/nextCursor is still non-terminal"
                ),
                "links": " although its continuation links.next is still non-terminal",
                "number": " although its total_page_count 8 still has outstanding pages",
            }[family]
        )
        assert result["incompleteReason"].endswith(suffix)


@pytest.mark.parametrize("with_total", [False, True])
async def test_number_short_terminal_page_keeps_wire_size_on_resume(with_total):
    calls = []

    async def fetch(controls):
        calls.append(controls)
        size = controls["pageSize"]
        number = controls["pageNumber"]
        return {
            "data": list(range(number * size, min((number + 1) * size, 26))),
            **({"total_element_count": 26} if with_total else {}),
        }

    result = await collect_batch(fetch, requested=25, family="number", start=1)
    assert result["items"] == [25]
    assert not result["incomplete"]
    assert all(call["pageSize"] == 25 for call in calls)


async def test_number_native_clamp_total_does_not_silently_truncate():
    async def fetch(controls):
        size = min(25, controls["pageSize"])
        number = controls["pageNumber"]
        return {
            "data": list(range(number * size, min((number + 1) * size, 51))),
            "total_element_count": 51,
        }

    result = await collect_batch(fetch, requested=100, family="number", start=1)
    assert result["items"] == list(range(25, 51))
    assert not result["incomplete"]


async def test_number_distinct_resumed_page_proves_oversized_discovery_width():
    calls = []

    async def fetch(controls):
        calls.append(controls.copy())
        start = controls["pageNumber"] * 200
        return {"data": [{"id": i} for i in range(start, start + 200)]}

    result = await collect_batch(fetch, requested=100, family="number", start=1)
    assert result["items"] == [{"id": i} for i in range(200, 400)]
    assert not result["incomplete"]
    assert result["nextPage"] == 2
    assert result["pages"] == 2
    assert result["_pageSize"] == {
        "requested": 100,
        "sent": [100, 100],
        "effective": 200,
        "returned": 200,
    }
    assert calls == [
        {"pageNumber": 1, "pageSize": 100},
        {"pageNumber": 0, "pageSize": 100},
    ]


async def test_number_unresolved_oversized_discovery_retains_original_page():
    calls = []

    async def fetch(controls):
        calls.append(controls.copy())
        return {"data": [{"id": i} for i in range(200)]}

    result = await collect_batch(fetch, requested=100, family="number", start=1)
    assert result["items"] == [{"id": i} for i in range(200)]
    assert result["incomplete"]
    assert "physical width and page-1 origin cannot be established" in result["incompleteReason"]
    assert result["nextPage"] is None
    assert result["pages"] == 2
    assert result["_pageSize"] == {
        "requested": 100,
        "sent": [100, 100],
        "effective": None,
        "returned": 200,
    }
    assert calls == [
        {"pageNumber": 1, "pageSize": 100},
        {"pageNumber": 0, "pageSize": 100},
    ]


@pytest.mark.parametrize(
    "marker",
    [
        {"total_element_count": 8},
        {"total_page_count": 3},
        {"has_next": True},
        {"nextToken": "next"},
        {"meta": {"hasMore": True}},
        {"meta": {"nextCursor": "next"}},
        {"links": {"next": "/next"}},
    ],
)
@pytest.mark.parametrize("adapter", ["client", "offset", "number"])
async def test_oversized_repeat_honors_every_present_outstanding_marker(adapter, marker):
    first = [{"id": i} for i in range(3)]
    calls = []

    async def get(path, *, key=None, params):
        calls.append(params.copy())
        return {"data": first, **marker}

    if adapter == "client":
        client = UniFiClient(Settings(api_key="synthetic-repeat-evidence"))
        client.get = get
        with pytest.raises(PaginationAbortedError) as error:
            await client.paginate_offset("/synthetic", page_size=2)
        assert error.value.items == first
        assert error.value.total_count == marker.get("total_element_count")
        assert next(iter(marker)) in str(error.value)
    else:
        result = await collect_batch(
            lambda controls: get("/synthetic", params=controls),
            requested=None,
            default_size=2,
            family=adapter,
        )
        assert result["items"] == first
        assert result["incomplete"]
        assert result["nextPage"] is None
        assert result["totalCount"] == marker.get("total_element_count")
        assert next(iter(marker)) in result["incompleteReason"]
    assert len(calls) == 2


async def test_offset_page_larger_than_declared_remainder_is_not_placed():
    calls = []

    async def fetch(controls):
        calls.append(dict(controls))
        return {"data": [{"id": i} for i in range(100)], "totalCount": 100}

    result = await collect_batch(
        fetch, requested=25, family="offset", start=50, omit_initial_offset=False
    )
    assert result["items"] == []
    assert result["incomplete"]
    assert result["nextOffset"] is None
    assert result["totalCount"] == 100
    assert len(calls) == 1
    assert "at most 50 records follow offset 50" in result["incompleteReason"]


async def test_client_offset_page_larger_than_declared_remainder_aborts():
    calls = []

    async def get(path, *, key=None, params=None):
        calls.append(dict(params))
        return {"data": [{"id": i} for i in range(100)], "totalCount": 100}

    client = UniFiClient(Settings(api_key="synthetic-identity-regression"))
    client.get = get
    with pytest.raises(PaginationAbortedError) as error:
        await client.paginate_offset("/synthetic", params={"offset": 50}, page_size=25)
    assert error.value.items == []
    assert error.value.total_count == 100
    assert len(calls) == 1
    assert "at most 50 records follow offset 50" in str(error.value)


# ---------------------------------------------------------------------------
# A number-family repeat names the earlier page it repeats, not the page before it.


async def test_a_repeat_of_an_earlier_page_names_that_page() -> None:
    # pageNumber 2 answers the records of pageNumber 0, not those of pageNumber 1.
    pages = {
        0: [{"id": "a"}, {"id": "b"}],
        1: [{"id": "c"}, {"id": "d"}],
        2: [{"id": "a"}, {"id": "b"}],
    }

    async def fetch(controls: dict[str, Any]) -> Any:
        return {"data": pages[controls["pageNumber"]]}

    result = await collect_batch(fetch, requested=None, default_size=2, family="number")
    assert result["incomplete"]
    assert result["incompleteReason"].startswith(
        "repeated page 0: the upstream answered the same page again; "
        "the controller returned the same entries again on page 2"
    )
    assert [row["id"] for row in result["items"]] == ["a", "b", "c", "d"]


async def test_a_repeat_of_the_previous_page_still_names_it() -> None:
    pages = {0: [{"id": "a"}, {"id": "b"}], 1: [{"id": "a"}, {"id": "b"}]}

    async def fetch(controls: dict[str, Any]) -> Any:
        return {"data": pages[controls["pageNumber"]]}

    result = await collect_batch(fetch, requested=None, default_size=2, family="number")
    assert result["incompleteReason"].startswith("repeated page 0: ")


def test_page_stop_names_the_matched_page_from_a_nonzero_start() -> None:
    history = PageHistory()
    history.add([{"id": "a"}], 5)
    history.add([{"id": "b"}], 6)
    stop = page_stop(
        [{"id": "a"}],
        {"data": [{"id": "a"}]},
        family="number",
        history=history,
        seen={("id", "a"), ("id", "b")},
        page=3,
        position=7,
        sent=1,
        total=None,
        supplied=2,
        kept=2,
        first_oversized=False,
    )
    assert stop is not None and stop.reason is not None
    assert stop.reason.startswith("repeated page 5: ")
    assert "again on page 7" in stop.reason


def test_record_identity_reads_id_fields_and_ignores_mac() -> None:
    assert record_identity({"mac": "aa:bb:cc:dd:ee:ff"}) is None
    assert record_identity({"id": "1"}) == ("id", "1")
    assert record_identity({"_id": "2"}) == ("_id", "2")
    assert record_identity({"uuid": "3"}) == ("uuid", "3")


_PROXY_SITES = "/v1/connector/consoles/c1/proxy/network/integration/v1/sites"


@pytest.mark.parametrize("adapter", ["client", "collect"])
async def test_cursor_fresh_token_repeat_aborts_hosts_and_sites(adapter: str) -> None:
    from unifi_fabric.shared_shapes._pagination import collect_cursor

    for path, page1, page2 in (
        (
            "/v1/hosts",
            {"data": [{"id": "h1"}], "nextToken": "tok-1"},
            {"data": [{"id": "h1"}], "nextToken": "tok-2"},
        ),
        (
            "/v1/sites",
            {"data": [{"siteId": "s1", "meta": {"n": 1}}], "nextToken": "tok-1"},
            {"data": [{"siteId": "s1", "meta": {"n": 2}}], "nextToken": "tok-2"},
        ),
    ):
        pages = iter([page1, page2])
        calls = 0

        async def get(req_path, *, key=None, params=None, _pages=pages):
            nonlocal calls
            calls += 1
            return next(_pages)

        if adapter == "client":
            client = UniFiClient(Settings(api_key="synthetic-cursor-repeat"))
            client.get = get
            with pytest.raises(PaginationAbortedError) as exc:
                await client.paginate(path)
            assert len(exc.value.items) == 1
        else:
            result = await collect_cursor(SimpleNamespace(get=get, paginate_max_pages=None), path)
            assert result["incomplete"] is True
            assert len(result["items"]) == 1
        assert calls == 2


@pytest.mark.parametrize("adapter", ["client", "collect"])
@pytest.mark.parametrize(
    "pages",
    [
        [{"data": [{"id": "s1"}], "incomplete": True}],
        [{"data": [{"id": "s1"}], "totalCount": 1, "hasMore": True}],
        [{"data": [{"id": "s1"}], "offset": 5, "totalCount": 1}],
        [{"data": [{"id": "s1"}], "count": 2, "totalCount": 1}],
        [
            {"data": [{"id": "s1"}], "offset": 0, "count": 1, "totalCount": 3},
            {"data": [{"id": "s2"}], "offset": 1, "count": 1, "totalCount": 2},
        ],
        [{"data": [{"id": "s1"}, {"id": "s1"}], "totalCount": 2}],
        [{"data": [{"name": "no-id"}], "totalCount": 1}],
    ],
    ids=[
        "incomplete-marker",
        "hasMore-contradicts-total",
        "offset-mismatch",
        "count-mismatch",
        "shrinking-totalCount",
        "duplicate-site-id",
        "missing-site-id",
    ],
)
async def test_proxy_sites_contradictory_envelopes_abort(
    adapter: str, pages: list[dict[str, Any]]
) -> None:
    it = iter(pages)

    async def get(path, *, key=None, params=None):
        return next(it)

    if adapter == "client":
        client = UniFiClient(Settings(api_key="synthetic-site-boundary"))
        client.get = get
        with pytest.raises(PaginationAbortedError):
            await client.paginate_offset(_PROXY_SITES, page_size=10)
    else:
        result = await collect_offset(
            SimpleNamespace(get=get, paginate_max_pages=None), _PROXY_SITES
        )
        assert result["incomplete"] is True


@pytest.mark.parametrize("adapter", ["client", "collect"])
@pytest.mark.parametrize(
    "pages",
    [
        [{"data": [{"id": "h1"}], "incomplete": True}],
        [{"data": [{"id": "h1"}], "hasMore": True}],
        [{"data": [{"id": "h1"}], "count": 2}],
        [{"data": [{"id": "h1"}], "totalCount": 2}],
        [
            {"data": [{"id": "h1"}], "totalCount": 3, "nextToken": "t2"},
            {"data": [{"id": "h2"}], "totalCount": 2},
        ],
    ],
    ids=[
        "incomplete-marker",
        "hasMore-without-nextToken",
        "count-mismatch",
        "short-terminal-total",
        "shrinking-totalCount",
    ],
)
async def test_cursor_contradictory_envelopes_abort(
    adapter: str, pages: list[dict[str, Any]]
) -> None:
    from unifi_fabric.shared_shapes._pagination import collect_cursor

    it = iter(pages)

    async def get(path, *, key=None, params=None):
        return next(it)

    is_short_total = len(pages) == 1 and pages[0].get("totalCount") == 2 and "count" not in pages[0]
    if adapter == "client":
        client = UniFiClient(Settings(api_key="synthetic-cursor-boundary"))
        client.get = get
        with pytest.raises(PaginationAbortedError) as exc:
            await client.paginate("/v1/hosts")
        if is_short_total:
            assert exc.value.items == [{"id": "h1"}]
            assert exc.value.total_count == 2
    else:
        result = await collect_cursor(
            SimpleNamespace(get=get, paginate_max_pages=None), "/v1/hosts"
        )
        assert result["incomplete"] is True
        if is_short_total:
            assert result["items"] == [{"id": "h1"}]
            assert result["totalCount"] == 2


async def test_paginate_links_detects_non_consecutive_cycle() -> None:
    pages = iter(
        [
            {"groups": [{"id": "g1"}], "links": {"next": "?page=2"}},
            {"groups": [{"id": "g2"}], "links": {"next": "?page=3"}},
            {"groups": [{"id": "g1"}], "links": {"next": "?page=4"}},
        ]
    )
    client = UniFiClient(Settings(api_key="synthetic-links-cycle"))

    async def get(path, *, key=None, params=None):
        return next(pages)

    client.get = get
    with pytest.raises(PaginationAbortedError, match="same page again") as exc:
        await client.paginate_links("/v1/groups", "groups")
    assert exc.value.items == [{"id": "g1"}, {"id": "g2"}]


def test_page_history_unidentified_pages_stay_linear() -> None:
    comparisons = 0

    class CountedInt(int):
        def __eq__(self, other: object) -> bool:
            nonlocal comparisons
            comparisons += 1
            return super().__eq__(other)

        def __hash__(self) -> int:
            return int.__hash__(self)

    history = PageHistory()
    for i in range(200):
        page = [{"mac": "aa:bb:cc:dd:ee:ff", "seq": CountedInt(i)}]
        assert history.match(page) is None
        history.add(page, i)
    assert comparisons < 50
    # Equality-preserving structural hash: 1 == 1.0 == True, dict key order, unhashable fallback.
    eq_history = PageHistory()
    eq_history.add([{"a": 1, "b": 2}, {"nested": [1, 2]}], 0)
    assert eq_history.match([{"b": 2.0, "a": True}]) == 0
    eq_history.add([{"raw": bytearray(b"abc")}], 1)
    assert eq_history.match([{"raw": bytearray(b"abc")}]) == 1


@pytest.mark.parametrize("adapter", ["client", "collect"])
async def test_proxy_sites_non_object_row_is_a_shape_error_before_the_total(adapter: str) -> None:
    async def get(path, *, key=None, params=None):
        return {"data": [None, {"id": "s1"}], "totalCount": 1}

    with pytest.raises(UniFiConnectionError, match="Unexpected response shape"):
        if adapter == "client":
            client = UniFiClient(Settings(api_key="synthetic-site-shape"))
            client.get = get
            await client.paginate_offset(_PROXY_SITES)
        else:
            await collect_offset(SimpleNamespace(get=get, paginate_max_pages=None), _PROXY_SITES)
