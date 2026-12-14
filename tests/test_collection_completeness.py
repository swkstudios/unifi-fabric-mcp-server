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
