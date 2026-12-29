"""Record identity, repeat comparison and paging stop decisions shared by pagination adapters.

``client.paginate_offset`` and the shared ``tools/_pagination`` loop both call
:func:`page_stop` for every page, so the two drains cannot disagree on when a repeated,
already-returned or misplaced page ends the drain.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

Identity = tuple[str, str | int]
IdentityFn = Callable[[Any], Identity | None]

_ROW_HASH_MAX_DEPTH = 8


def record_identity(record: Any) -> Identity | None:
    """Read the first usable upstream identity without changing the record.

    Only ``id``, ``_id`` and ``uuid`` name one record. A ``mac`` names the device a record
    is about: every event, log, session or history row of one device carries the same one,
    so it is never an identity. A row with none of the three is unidentified and a repeat
    is judged on the whole body.
    """
    if isinstance(record, dict):
        for key in ("id", "_id", "uuid"):
            value = record.get(key)
            if (isinstance(value, str) and value) or (
                isinstance(value, int) and not isinstance(value, bool)
            ):
                return key, value
    return None


def site_record_identity(record: Any) -> Identity | None:
    """Route-scoped identity for Site Manager ``/v1/sites`` (``siteId`` then standard IDs)."""
    if isinstance(record, dict):
        value = record.get("siteId")
        if (isinstance(value, str) and value) or (
            isinstance(value, int) and not isinstance(value, bool)
        ):
            return "siteId", value
    return record_identity(record)


def _row_hash(value: Any, depth: int = 0) -> int | None:
    """Bounded-depth structural hash preserving Python equality (``1 == 1.0 == True``).

    Returns ``None`` when any nested value is unhashable; callers fall back to exact equality.
    """
    if isinstance(value, (type(None), bool, int, float, complex, str, bytes)):
        return hash(value)
    if isinstance(value, dict):
        if depth >= _ROW_HASH_MAX_DEPTH:
            return hash(("dict", len(value)))
        pairs: list[tuple[int, int]] = []
        for k, v in value.items():
            kh = _row_hash(k, depth + 1)
            vh = _row_hash(v, depth + 1)
            if kh is None or vh is None:
                return None
            pairs.append((kh, vh))
        pairs.sort()
        return hash(("dict", tuple(pairs)))
    if isinstance(value, (list, tuple)):
        tag = "list" if isinstance(value, list) else "tuple"
        if depth >= _ROW_HASH_MAX_DEPTH:
            return hash((tag, len(value)))
        items: list[int] = []
        for item in value:
            ih = _row_hash(item, depth + 1)
            if ih is None:
                return None
            items.append(ih)
        return hash((tag, tuple(items)))
    if isinstance(value, (set, frozenset)):
        if depth >= _ROW_HASH_MAX_DEPTH:
            return hash(("set", len(value)))
        items = []
        for item in value:
            ih = _row_hash(item, depth + 1)
            if ih is None:
                return None
            items.append(ih)
        items.sort()
        return hash(("set", tuple(items)))
    try:
        return hash(value)
    except TypeError:
        return None


def _page_identities(
    rows: list[Any], identity_fn: IdentityFn = record_identity
) -> list[Identity] | None:
    if not rows:
        return None
    identities: list[Identity] = []
    for row in rows:
        identity = identity_fn(row)
        if identity is None:
            return None
        identities.append(identity)
    return identities


def identified_page(rows: list[Any], identity_fn: IdentityFn = record_identity) -> bool:
    """Whether every row has a usable identity."""
    return bool(rows) and all(identity_fn(row) is not None for row in rows)


def page_is_repeat(
    rows: list[Any], previous: list[Any], identity_fn: IdentityFn = record_identity
) -> bool:
    """Recognize equal and prefix pages, even when live fields have changed."""
    if not rows or len(rows) > len(previous):
        return False
    row_ids = _page_identities(rows, identity_fn)
    if row_ids is not None:
        prev_ids = _page_identities(previous, identity_fn)
        if prev_ids is not None:
            return row_ids == prev_ids[: len(rows)]
    return rows == previous[: len(rows)]


def unique_page_rows(
    rows: list[Any],
    gathered: list[Any],
    seen: set[Identity | None] | None = None,
    *,
    identity_fn: IdentityFn = record_identity,
) -> list[Any]:
    """Drop the rows of an identified page that an EARLIER page already returned.

    ``seen`` holds the identities of earlier pages and gains this page's identities only
    after the page is compared, so two rows of the same page are never dropped as
    duplicates of each other: the upstream page passes through verbatim.
    """
    if seen is None:
        seen = {identity_fn(row) for row in gathered}
    identities = [identity_fn(row) for row in rows]
    result = (
        [row for row, identity in zip(rows, identities, strict=True) if identity not in seen]
        if bool(rows) and all(identity is not None for identity in identities)
        else rows
    )
    seen.update(identities)
    return result


def nothing_new(
    rows: list[Any],
    seen: set[Identity | None],
    *,
    identity_fn: IdentityFn = record_identity,
) -> bool:
    """Whether an identified, nonempty page holds only identities earlier pages returned."""
    ids = _page_identities(rows, identity_fn)
    return ids is not None and all(identity in seen for identity in ids)


class PageHistory:
    """Index identified and hashed unidentified candidates while preserving exact equality."""

    def __init__(self, identity_fn: IdentityFn = record_identity) -> None:
        self.identity_fn = identity_fn
        self.pages: list[list[Any]] = []
        self.offsets: list[int | None] = []
        self._page_ids: list[list[Identity] | None] = []
        self._identified: dict[Identity, list[int]] = {}
        self._by_first_hash: dict[int, list[int]] = {}
        self._unidentified_by_hash: dict[int, list[int]] = {}
        self._unhashable: list[int] = []
        self._unidentified_unhashable: list[int] = []

    def match(self, rows: list[Any]) -> int | None:
        """Index of the earliest gathered page that ``rows`` equals or prefixes."""
        if not rows:
            return None
        row_ids = _page_identities(rows, self.identity_fn)
        first_hash = _row_hash(rows[0])
        if row_ids is not None:
            unid = (
                self._unidentified_by_hash.get(first_hash, []) + self._unidentified_unhashable
                if first_hash is not None
                else [i for i, ids in enumerate(self._page_ids) if ids is None]
            )
            candidates = sorted(self._identified.get(row_ids[0], []) + unid)
            for index in candidates:
                prev = self.pages[index]
                if len(rows) > len(prev):
                    continue
                prev_ids = self._page_ids[index]
                if prev_ids is not None:
                    if row_ids == prev_ids[: len(rows)]:
                        return index
                elif rows == prev[: len(rows)]:
                    return index
            return None
        if first_hash is not None:
            candidates = sorted(self._by_first_hash.get(first_hash, []) + self._unhashable)
        else:
            candidates = list(range(len(self.pages)))
        for index in candidates:
            prev = self.pages[index]
            if len(rows) <= len(prev) and rows == prev[: len(rows)]:
                return index
        return None

    def repeated(self, rows: list[Any]) -> bool:
        """Compare only possible identities, or exact body equality without IDs."""
        return self.match(rows) is not None

    def add(self, rows: list[Any], offset: int | None = None) -> None:
        """Retain each physical page verbatim for prefix and identity comparisons."""
        index = len(self.pages)
        self.pages.append(rows)
        self.offsets.append(offset)
        ids = _page_identities(rows, self.identity_fn)
        self._page_ids.append(ids)
        if ids is not None:
            self._identified.setdefault(ids[0], []).append(index)
        if rows:
            first_hash = _row_hash(rows[0])
            if first_hash is not None:
                self._by_first_hash.setdefault(first_hash, []).append(index)
                if ids is None:
                    self._unidentified_by_hash.setdefault(first_hash, []).append(index)
            else:
                self._unhashable.append(index)
                if ids is None:
                    self._unidentified_unhashable.append(index)


def repeat_paging_evidence(
    response: Any, *, total: int | None, gathered: int, answered_page: int
) -> str | None:
    """Read all affirmative outstanding evidence before inferring an unpaged endpoint.

    Returns a clause with its own subject ("it declared ...", "its continuation ... is still
    non-terminal"), so a reason reads "... although <clause>"
    (REPEATED-OVERSIZED-TOTAL wording), or None when nothing declares more records.
    """
    if total is not None and gathered < total:
        field = "total"
        for name in ("totalCount", "total", "total_element_count"):
            # Names the envelope field that declared the total; no record is filtered.
            if isinstance(response, dict) and response.get(name) == total:
                field = name
                break
        return f"it declared {field} {total} ({gathered} of {total} records gathered)"
    if not isinstance(response, dict):
        return None
    answered = response.get("page_number")
    if isinstance(answered, int) and not isinstance(answered, bool) and answered >= 0:
        answered_page = answered
    pages = response.get("total_page_count")
    if isinstance(pages, int) and not isinstance(pages, bool) and pages > answered_page + 1:
        return f"its total_page_count {pages} still has outstanding pages"
    if response.get("has_next") is True:
        return "its continuation has_next is still non-terminal"
    if response.get("nextToken") not in (None, ""):
        return "its continuation nextToken is still non-terminal"
    meta = response.get("meta")
    if isinstance(meta, dict) and (
        meta.get("hasMore") is True or meta.get("nextCursor") not in (None, "")
    ):
        return "its continuation meta.hasMore/nextCursor is still non-terminal"
    links = response.get("links")
    if isinstance(links, dict) and links.get("next") not in (None, ""):
        return "its continuation links.next is still non-terminal"
    return None


@dataclass(frozen=True)
class PageStop:
    """A page that ends the drain: complete (``reason`` None) or aborted with ``reason``."""

    reason: str | None


def page_stop(
    rows: list[Any],
    response: Any,
    *,
    family: str,
    history: PageHistory,
    seen: set[Identity | None],
    page: int,
    position: int,
    sent: Any,
    total: int | None,
    supplied: int,
    kept: int,
    first_oversized: bool,
    record_offset: int | None = None,
    requested: int | None = None,
    identity_fn: IdentityFn | None = None,
) -> PageStop | None:
    """Decide whether one fetched page ends the drain, before any of it is appended.

    ``page`` is the 1-based count of pages answered (this one included), ``position`` the
    wire position sent (``offset`` for the offset family, ``pageNumber`` for the number
    family), ``supplied`` the start offset plus the records gathered once, and ``kept``
    the records gathered once. ``seen`` holds the identities of earlier pages and
    ``record_offset`` the record offset of this page for the number family. Returns None
    when the page is appended. A repeated page, or an identified page that returns only
    records earlier pages returned, is complete only when it exceeded the sent size and
    nothing shows more records exist (the endpoint is unpaged); otherwise it aborts with a
    reason naming the evidence. Only the offset and number families can stop on a second
    oversized page without identities.
    """
    id_fn = history.identity_fn if identity_fn is None else identity_fn
    sent_int = sent if isinstance(sent, int) and not isinstance(sent, bool) else None
    matched = history.match(rows)
    stale = (
        matched is None
        and family in {"offset", "number", "cursor", "carrier", "links"}
        and nothing_new(rows, seen, identity_fn=id_fn)
    )
    if matched is not None or stale:
        evidence = repeat_paging_evidence(
            response,
            total=total,
            gathered=supplied,
            answered_page=position if family == "number" else page - 1,
        )
        oversized = (sent_int is not None and len(rows) > sent_int) or (
            family == "number" and first_oversized
        )
        if oversized and evidence is None:
            return PageStop(None)
        if family == "offset" and matched is not None:
            origin = history.offsets[matched] or 0
            reason = (
                f"page {page} at offset {position} returned the records already returned "
                f"at offsets {origin}-{origin + len(rows) - 1}: the upstream ignores offset, "
                "so records past the first page cannot be reached by paging"
            )
        elif family == "offset":
            reason = (
                f"page {page} at offset {position} returned only records already returned "
                "on earlier pages: the upstream ignores offset, so records past the first "
                "page cannot be reached by paging"
            )
        elif family in {"cursor", "carrier"} and matched is not None:
            earlier = history.offsets[matched]
            reason = (
                f"repeated page {earlier if earlier is not None else matched + 1}: "
                f"the upstream answered the same page again on page {page} under a new cursor"
            )
        elif family in {"cursor", "carrier"}:
            reason = (
                f"page {page} returned only records earlier pages already returned "
                "under a new cursor"
            )
        elif matched is not None:
            # Name the page this one repeats (its sent pageNumber), not the page before it.
            earlier = history.offsets[matched]
            reason = (
                f"repeated page {earlier if earlier is not None else position - 1}: the "
                "upstream answered the same page again; the controller returned the same "
                f"entries again on page {position}"
            )
        elif family == "links":
            reason = (
                f"page {position} returned only entries earlier pages already returned: "
                "the controller did not page by page"
            )
        else:
            reason = (
                f"page {position} returned only entries earlier pages already returned: "
                "the controller did not page by pageNumber"
            )
        if family == "offset" and requested is not None:
            reason += f" ({kept} of {requested} requested records gathered)"
        if family == "offset" and matched is not None and len(rows) == len(history.pages[matched]):
            reason += "; repeated page: the server returned the same page again"
        if evidence is not None:
            reason += f" although {evidence}"
        elif total is not None:
            reason += f" ({kept} of {total} records gathered)"
        return PageStop(reason)
    if (
        rows
        and len(history.pages) == 1
        and family in {"offset", "number"}
        and first_oversized
        and sent_int is not None
        and len(rows) > sent_int
        and (not identified_page(history.pages[0], id_fn) or not identified_page(rows, id_fn))
    ):
        # The number family sends pageNumber and pageSize: name the page number, the record
        # offset it starts at and the size control actually sent.
        where = (
            f"at offset {position}"
            if family == "offset"
            else f"(pageNumber {position}, record offset {record_offset})"
        )
        control = "limit" if family == "offset" else "pageSize"
        return PageStop(
            f"page {page} {where} returned {len(rows)} rows for a sent {control} "
            f"of {sent_int}, after page 1 also exceeded its sent {control}; "
            "these records carry no id, _id or uuid field, so a server that ignores "
            "offset cannot be told apart from new records; "
            f"returned page 1 ({kept} records) only"
        )
    if (
        family == "offset"
        and rows
        and position > 0
        and isinstance(total, int)
        and not isinstance(total, bool)
        and position + len(rows) > total
    ):
        # No more than total - offset records can follow an offset; a larger page
        # proves the upstream ignores offset, so its records cannot be placed.
        return PageStop(
            f"page {page} at offset {position} returned {len(rows)} rows although the "
            f"upstream declared totalCount {total}, so at most {max(0, total - position)} "
            f"records follow offset {position}: the upstream ignores offset, so records "
            f"cannot be placed by offset ({kept} records gathered)"
        )
    return None
