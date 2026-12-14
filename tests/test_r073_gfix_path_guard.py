from types import SimpleNamespace

import pytest

from tests import test_invariants_arrays_numbers_and_path_ids as subject


def test_refused_target_with_rewritten_id_is_checked(monkeypatch):
    sent = SimpleNamespace(method="GET", path="/site/other", raw_path="/site/other", query="")
    monkeypatch.setattr(subject.sc, "route", lambda path: ("network", path))
    monkeypatch.setattr(subject.sc, "specs", lambda: {"network": object()})
    monkeypatch.setattr(subject.sc, "_match", lambda spec, path: ("/site/{id}", {"id": "other"}))
    monkeypatch.setitem(
        subject._PATH_ID_OPERATIONS, ("tool", "id"), {("network", "GET", "/site/{id}")}
    )
    with pytest.raises(AssertionError, match="path value was not sent"):
        subject._assert_refused_target_paths([sent], "a/b", "tool", "id", {})


def test_refused_lookup_does_not_require_detail_request(monkeypatch):
    sent = SimpleNamespace(method="GET", path="/site", raw_path="/site", query="")
    monkeypatch.setattr(subject.sc, "route", lambda path: ("network", path))
    monkeypatch.setattr(subject.sc, "specs", lambda: {"network": object()})
    monkeypatch.setattr(subject.sc, "_match", lambda spec, path: ("/site", {}))
    monkeypatch.setitem(
        subject._PATH_ID_OPERATIONS, ("tool", "id"), {("network", "GET", "/site/{id}")}
    )
    subject._assert_refused_target_paths([sent], "a/b", "tool", "id", {})
