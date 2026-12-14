"""One unusable native value never aborts an incident evidence document.

A huge integer timestamp (beyond float range), an ISO time that leaves years 1 to 9999
once its UTC offset is applied, and a numeric string past the interpreter's integer digit
limit are each one ``malformed`` time; a huge integer Protect ``score`` is kept as the
integer it is. The rest of the document is still built and validates.
"""

from __future__ import annotations

import copy
import json
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from unifi_fabric.families.statistics import system_log
from unifi_fabric.shared_shapes import _incident_document as ie

HOST_ID = "host-001"
START_S = 1_791_744_000
END_S = 1_791_747_600
GOOD_MS = START_S * 1000 + 10

#: Each value is one unusable time; every one used to raise out of the whole document.
UNUSABLE_TIMES: dict[str, Any] = {
    "int beyond float range": 10**400,
    "negative int beyond float range": -(10**400),
    "ISO before year 1 after its offset": "0001-01-01T00:00:00+14:00",
    "ISO after year 9999 after its offset": "9999-12-31T23:59:59-14:00",
    "numeric string past the digit limit": "9" * 5000,
    "decimal string past the digit limit": "9" * 5000 + ".5",
}


@pytest.fixture()
def client() -> Any:
    c = AsyncMock()
    c.paginate_max_pages = None
    return c


@pytest.fixture()
def registry() -> Any:
    r = AsyncMock()
    r.resolve_key_for_host = AsyncMock(return_value=None)
    r.resolve_host_id = AsyncMock(return_value=HOST_ID)
    r.resolve_site_slug = AsyncMock(return_value="default")
    return r


def _answer(rows: list[Any]) -> Any:
    page = {"data": rows, "page_number": 0, "total_page_count": 1, "total_element_count": len(rows)}

    async def request(method: str, path: str, **_: Any) -> httpx.Response:
        assert method == "POST" and path.endswith("/system-log/all")
        return httpx.Response(200, json=copy.deepcopy(page))

    return request


@pytest.mark.parametrize("value", list(UNUSABLE_TIMES.values()), ids=list(UNUSABLE_TIMES))
async def test_one_unusable_network_timestamp_marks_only_that_record_malformed(
    client: Any, registry: Any, value: Any
) -> None:
    rows = [
        {"id": "good-1", "key": "K", "timestamp": GOOD_MS},
        {"id": "bad", "key": "K", "timestamp": value},
        {"id": "good-2", "key": "K", "timestamp": GOOD_MS + 1},
    ]
    client.request.side_effect = _answer(rows)
    doc = await system_log._collect_network_incident_evidence(
        client, registry, "h", "Default", START_S, END_S
    )
    ie.validate_document(doc)
    by_id = {r["provenance"]["record_id"]: r for r in doc["records"]}
    assert set(by_id) == {"good-1", "bad", "good-2"}
    assert by_id["bad"]["time"]["status"] == "malformed"
    assert by_id["bad"]["time"]["epoch_ms"] is None and by_id["bad"]["time"]["utc"] is None
    assert by_id["good-1"]["time"]["status"] == by_id["good-2"]["time"]["status"] == "in_window"
    source = doc["sources"][0]
    assert source["outcome"] == "partial" and source["partial_reasons"] == ["untimed_records"]
    assert source["counts"]["records"] == 3
    assert source["coverage"]["observed_window"]["earliest_epoch_ms"] == GOOD_MS
    assert source["coverage"]["observed_window"]["latest_epoch_ms"] == GOOD_MS + 1


@pytest.mark.parametrize("value", list(UNUSABLE_TIMES.values()), ids=list(UNUSABLE_TIMES))
def test_parse_event_time_returns_malformed(value: Any) -> None:
    window = ie.make_window(START_S * 1000, END_S * 1000)
    time = ie.parse_event_time({"timestamp": value}, "timestamp", window)
    assert (time.status, time.epoch_ms, time.utc, time.precision) == (
        "malformed",
        None,
        None,
        None,
    )


@pytest.mark.parametrize(
    ("value", "epoch_ms"),
    [
        ("0001-01-01T00:00:00Z", ie.MIN_ISO_EPOCH_MS),
        ("0001-01-01T14:00:00+14:00", ie.MIN_ISO_EPOCH_MS),
        ("9999-12-31T23:59:59.999Z", ie.MAX_ISO_EPOCH_MS),
        ("9999-12-31T09:59:59.999-14:00", ie.MAX_ISO_EPOCH_MS),
    ],
)
def test_the_iso_range_ends_still_parse(value: str, epoch_ms: int) -> None:
    window = ie.make_window(START_S * 1000, END_S * 1000)
    time = ie.parse_event_time({"timestamp": value}, "timestamp", window)
    assert time.status == "out_of_window" and time.epoch_ms == epoch_ms


def _protect_doc(row: dict[str, Any]) -> dict[str, Any]:
    read = ie.SourceRead(
        source_id="protect-events",
        route="GET /proxy/protect/api/events",
        scope=ie.SourceScope(
            host_id=HOST_ID, site=None, log_class=None, camera_id=None, event_types=None
        ),
        rows=[row, {"id": "ok", "type": "motion", "start": GOOD_MS}],
    )
    return ie.build_document(
        rules=ie.PROTECT_RULES,
        host_id=HOST_ID,
        site=None,
        window=ie.make_window(START_S * 1000, END_S * 1000),
        reads=[read],
        page_cap=None,
    )


def test_a_huge_protect_start_is_one_malformed_time() -> None:
    doc = _protect_doc({"id": "bad", "type": "motion", "start": 10**400})
    ie.validate_document(doc)
    by_id = {r["provenance"]["record_id"]: r for r in doc["records"]}
    assert by_id["bad"]["time"]["status"] == "malformed"
    assert by_id["ok"]["time"]["status"] == "in_window"


def test_a_huge_integer_protect_score_is_kept_and_the_document_is_built() -> None:
    doc = _protect_doc({"id": "big", "type": "motion", "start": GOOD_MS, "score": 10**400})
    ie.validate_document(doc)
    by_id = {r["provenance"]["record_id"]: r for r in doc["records"]}
    assert by_id["big"]["attributes"]["score"] == 10**400
    assert "score" not in by_id["big"]["attributes"]["wrong_typed_fields"]
    assert json.loads(json.dumps(doc)) == doc


def test_a_non_finite_float_score_is_still_wrong_typed() -> None:
    doc = _protect_doc({"id": "nan", "type": "motion", "start": GOOD_MS, "score": float("inf")})
    by_id = {r["provenance"]["record_id"]: r for r in doc["records"]}
    assert by_id["nan"]["attributes"]["score"] is None
    assert by_id["nan"]["attributes"]["wrong_typed_fields"] == ["score"]
