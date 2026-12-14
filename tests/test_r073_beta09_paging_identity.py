"""A number-family repeat names the earlier page it repeats, not the page before it."""

from __future__ import annotations

from typing import Any

from unifi_fabric._paging_identity import PageHistory, page_stop
from unifi_fabric.shared_shapes._pagination import collect_batch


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
