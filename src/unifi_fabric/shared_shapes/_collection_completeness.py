"""Completeness checks for state used as write and inventory evidence."""

import re
from typing import Any

from ..matching import id_key, usable_native_id

COLLECTION_TOTAL_KEYS = ("total", "totalCount", "total_count", "total_element_count")
CONNECTED_CONTROLS = ("offset", "nextOffset", "_nextOffset", "hasMore", "has_more")
CONNECTED_DRAIN_COMPLETE = "_drainComplete"
CONNECTED_DRAIN_NEXT_OFFSET = "_drainNextOffset"


def is_connected_client_path(path: str) -> bool:
    return (
        re.fullmatch(
            r"/v1/connector/consoles/[^/]+/proxy/network/integration/v1/sites/[^/]+/clients",
            path,
        )
        is not None
    )


def connected_page_envelope(response: Any) -> dict[str, Any]:
    return (
        {key: value for key, value in response.items() if key != "data"}
        if isinstance(response, dict)
        else {}
    )


def require_distinct_connected_ids(rows: list[Any], seen: set[str]) -> None:
    identities: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(
                f"connected-client page has an invalid row shape: {type(row).__name__}"
            )
        native_id = row.get("id")
        if not usable_native_id(native_id):
            raise ValueError("connected-client page has a row without a non-empty string id")
        identity = id_key(native_id)
        if identity in seen or identity in identities:
            raise ValueError("connected-client pages repeat a native record identity")
        identities.add(identity)
    seen.update(identities)


PARTIAL_COLLECTION_KEYS = (
    "incomplete",
    "_incomplete",
    "incompleteReason",
    "hasMore",
    "has_more",
    "nextPage",
    "_nextPage",
    "nextToken",
    "_continuation",
    "_nextCursor",
    "_nextOffset",
    "nextOffset",
    "nextCursor",
    "next_cursor",
)


def _metadata_field(key: Any) -> bool:
    return isinstance(key, str) and (
        key in {"meta", "pagination"} or key.startswith("_wrapperFields")
    )


def collection_metadata(response: Any) -> list[dict[str, Any]]:
    if not isinstance(response, dict):
        return []
    holders = [response]
    for key, value in response.items():
        if _metadata_field(key):
            holders.extend(collection_metadata(value))
    return holders


def partial_collection_marker(response: Any, *, ignored: tuple[str, ...] = ()) -> str | None:
    return next(
        (
            key
            for holder in collection_metadata(response)
            for key in PARTIAL_COLLECTION_KEYS
            if key not in ignored
            and holder.get(key) is not None
            and holder[key] is not False
            and holder[key] != ""
            and (key != "incompleteReason" or holder[key])
        ),
        None,
    )


def connected_page_total(response: Any, previous: int | None, count: int) -> int | None:
    if previous is not None and previous < count:
        raise ValueError("connected-client page has an invalid total")
    totals = set() if previous is None else {previous}
    for holder in collection_metadata(response):
        for key in COLLECTION_TOTAL_KEYS:
            if (value := holder.get(key)) is None:
                continue
            if type(value) is not int or value < count:
                raise ValueError(f"connected-client page has an invalid total ({key})")
            totals.add(value)
    if len(totals) > 1:
        raise ValueError("connected-client page has contradictory or incomplete evidence")
    return next(iter(totals), None)


def connected_page_boundary(
    response: Any,
    previous_total: int | None,
    offset: int,
    count: int,
    *,
    expected_rows: bool = False,
) -> tuple[int | None, bool | None]:
    contradiction = "connected-client page has contradictory or incomplete evidence"
    if expected_rows and count == 0:
        raise ValueError("connected-client page is empty after an affirmative continuation")
    end = offset + count
    total = connected_page_total(response, previous_total, end)
    more: set[bool] = set()
    for holder in collection_metadata(response):
        if "offset" in holder and (type(holder["offset"]) is not int or holder["offset"] != offset):
            raise ValueError(contradiction)
        if "count" in holder and (type(holder["count"]) is not int or holder["count"] != count):
            raise ValueError(contradiction)
        for key in ("hasMore", "has_more"):
            if key in holder:
                if type(holder[key]) is not bool:
                    raise ValueError(contradiction)
                more.add(holder[key])
        for key in ("nextOffset", "_nextOffset"):
            if key in holder:
                value = holder[key]
                if value is not None and (type(value) is not int or value != end):
                    raise ValueError(contradiction)
                more.add(value is not None)
        links = holder.get("links")
        if (
            holder.get("err", False) is not False
            or holder.get("isError", False) is not False
            or holder.get("error")
            or isinstance(links, dict)
            and links.get("next") not in (None, "")
        ):
            raise ValueError(contradiction)
    if (
        partial_collection_marker(response, ignored=CONNECTED_CONTROLS)
        or len(more) > 1
        or True in more
        and (count == 0 or total == end)
        or False in more
        and total is not None
        and total != end
    ):
        raise ValueError(contradiction)
    return total, next(iter(more), None)


def collection_totals_match(response: Any, count: int, *, nullable: bool = False) -> bool:
    return all(
        nullable and holder[key] is None or type(holder[key]) is int and holder[key] == count
        for holder in collection_metadata(response)
        for key in COLLECTION_TOTAL_KEYS
        if key in holder
    )


def complete_classic_rows(response: Any) -> list[dict[str, Any]]:
    if (
        not isinstance(response, dict)
        or response.get("err", False) is not False
        or response.get("isError", False) is not False
        or response.get("error")
        or not isinstance(meta := response.get("meta"), dict)
        or meta.get("rc") != "ok"
        or not isinstance(rows := response.get("data"), list)
        or not all(isinstance(row, dict) for row in rows)
        or partial_collection_marker(response)
        or not collection_totals_match(response, len(rows))
        or any(
            type(holder["count"]) is not int or holder["count"] != len(rows)
            for holder in collection_metadata(response)
            if "count" in holder
        )
    ):
        raise ValueError("incomplete or unsuccessful Classic collection")
    return rows


def complete_connected_rows(response: Any, *, client_drain: bool = True) -> list[dict[str, Any]]:
    holders = collection_metadata(response)
    complete = client_drain and bool(holders) and holders[0].get(CONNECTED_DRAIN_COMPLETE) is True
    if (
        not isinstance(response, dict)
        or response.get("err", False) is not False
        or response.get("isError", False) is not False
        or response.get("error")
        or any(
            client_drain
            and CONNECTED_DRAIN_COMPLETE in holder
            and (not complete or holder[CONNECTED_DRAIN_COMPLETE] is not True)
            for holder in holders
        )
        or (client_drain and any(CONNECTED_DRAIN_NEXT_OFFSET in holder for holder in holders))
        or partial_collection_marker(response, ignored=CONNECTED_CONTROLS if complete else ())
        or not isinstance(rows := response.get("data"), list)
        or not all(isinstance(row, dict) for row in rows)
        or "totalCount" not in response
        or not collection_totals_match(response, len(rows), nullable=True)
    ):
        raise ValueError("connected-client conflict scan is incomplete")
    return rows
