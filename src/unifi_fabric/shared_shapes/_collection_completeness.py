"""Completeness checks for state used as write and inventory evidence."""

import re
from typing import Any

from ..matching import id_key, usable_native_id

COLLECTION_TOTAL_KEYS = ("total", "totalCount", "total_count", "total_element_count")
CONNECTED_CONTROLS = ("offset", "nextOffset", "_nextOffset", "hasMore", "has_more")
CURSOR_CONTROLS = ("nextToken", "hasMore", "has_more")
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


def is_proxy_sites_path(path: str) -> bool:
    return (
        re.fullmatch(
            r"/v1/connector/consoles/[^/]+/proxy/network/integration/v1/sites",
            path,
        )
        is not None
    )


def is_network_integration_path(path: str) -> bool:
    return (
        re.fullmatch(
            r"/v1/connector/consoles/[^/]+/proxy/network/integration/v1/.+",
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


def distinct_site_ids_error(rows: list[Any], seen: set[str]) -> str | None:
    identities: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            return f"site page has an invalid row shape: {type(row).__name__}"
        native_id = row.get("id") if row.get("id") is not None else row.get("_id")
        if not usable_native_id(native_id):
            return "site page has a row without a non-empty string id"
        identity = id_key(native_id)
        if identity in seen or identity in identities:
            return "site pages repeat a site identity"
        identities.add(identity)
    seen.update(identities)
    return None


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


def _page_total_checked(
    response: Any,
    previous: int | None,
    count: int,
    *,
    label: str,
    stable_total: bool = True,
) -> tuple[int | None, str | None]:
    if stable_total and previous is not None and previous < count:
        return None, f"{label} has an invalid total"
    totals: set[int] = set() if (previous is None or not stable_total) else {previous}
    for holder in collection_metadata(response):
        for key in COLLECTION_TOTAL_KEYS:
            if (value := holder.get(key)) is None:
                continue
            if type(value) is not int or value < count:
                return None, f"{label} has an invalid total ({key})"
            totals.add(value)
    if len(totals) > 1:
        return None, f"{label} has contradictory or incomplete evidence"
    if totals:
        return next(iter(totals)), None
    if previous is not None and previous < count:
        return None, f"{label} has an invalid total"
    return previous, None


def connected_page_total(response: Any, previous: int | None, count: int) -> int | None:
    total, error = _page_total_checked(response, previous, count, label="connected-client page")
    if error is not None:
        raise ValueError(error)
    return total


def offset_page_boundary(
    response: Any,
    previous_total: int | None,
    offset: int,
    count: int,
    *,
    expected_rows: bool = False,
    label: str = "offset page",
    stable_total: bool = True,
) -> tuple[int | None, bool | None, str | None]:
    contradiction = f"{label} has contradictory or incomplete evidence"
    end = offset + count
    if stable_total:
        if expected_rows and count == 0:
            return None, None, f"{label} is empty after an affirmative continuation"
        min_total = end
    else:
        min_total = 0 if count == 0 else end
    total, error = _page_total_checked(
        response, previous_total, min_total, label=label, stable_total=stable_total
    )
    if error is not None:
        return None, None, error
    if expected_rows and count == 0 and (total is None or total > offset):
        return None, None, f"{label} is empty after an affirmative continuation"
    more: set[bool] = set()
    for holder in collection_metadata(response):
        if "offset" in holder and (type(holder["offset"]) is not int or holder["offset"] != offset):
            return None, None, contradiction
        if "count" in holder and (type(holder["count"]) is not int or holder["count"] != count):
            return None, None, contradiction
        for key in ("hasMore", "has_more"):
            if key in holder:
                if type(holder[key]) is not bool:
                    return None, None, contradiction
                more.add(holder[key])
        for key in ("nextOffset", "_nextOffset"):
            if key in holder:
                value = holder[key]
                if value is not None and (type(value) is not int or value != end):
                    return None, None, contradiction
                more.add(value is not None)
        links = holder.get("links")
        if (
            holder.get("err", False) is not False
            or holder.get("isError", False) is not False
            or holder.get("error")
            or isinstance(links, dict)
            and links.get("next") not in (None, "")
        ):
            return None, None, contradiction
    if (
        partial_collection_marker(response, ignored=CONNECTED_CONTROLS)
        or len(more) > 1
        or True in more
        and (count == 0 or total == end)
        or False in more
        and total is not None
        and (total != end if (stable_total or count > 0) else total > end)
    ):
        return None, None, contradiction
    return total, next(iter(more), None), None


def connected_page_boundary(
    response: Any,
    previous_total: int | None,
    offset: int,
    count: int,
    *,
    expected_rows: bool = False,
) -> tuple[int | None, bool | None]:
    total, more, error = offset_page_boundary(
        response,
        previous_total,
        offset,
        count,
        expected_rows=expected_rows,
        label="connected-client page",
    )
    if error is not None:
        raise ValueError(error)
    return total, more


def cursor_page_boundary(
    response: Any,
    previous_total: int | None,
    gathered: int,
    count: int,
    *,
    has_next: bool,
    resumed: bool = False,
    label: str = "cursor page",
) -> tuple[int | None, str | None]:
    contradiction = f"{label} has contradictory or incomplete evidence"
    total, error = _page_total_checked(response, previous_total, gathered, label=label)
    if error is not None:
        return None, error
    more: set[bool] = set()
    for holder in collection_metadata(response):
        if "count" in holder and (type(holder["count"]) is not int or holder["count"] != count):
            return None, contradiction
        for key in ("hasMore", "has_more"):
            if key in holder:
                if type(holder[key]) is not bool:
                    return None, contradiction
                more.add(holder[key])
        links = holder.get("links")
        if (
            holder.get("err", False) is not False
            or holder.get("isError", False) is not False
            or holder.get("error")
            or isinstance(links, dict)
            and links.get("next") not in (None, "")
        ):
            return None, contradiction
    if (
        partial_collection_marker(response, ignored=CURSOR_CONTROLS)
        or len(more) > 1
        or (True in more and not has_next)
        or (False in more and has_next)
    ):
        return None, contradiction
    if not has_next and not resumed and total is not None and total > gathered:
        return total, f"{label} declared total {total} but supplied only {gathered} records"
    return total, None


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
