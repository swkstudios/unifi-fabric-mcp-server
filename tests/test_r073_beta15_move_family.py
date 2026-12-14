"""P15 regression checks."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from types import SimpleNamespace

import move_family as check


@pytest.mark.parametrize("failure", [KeyboardInterrupt, SystemExit, RuntimeError])
def test_rollback_on_baseexception(tmp_path, monkeypatch, failure):
    target = tmp_path / "module.py"
    target.write_text("before")
    plan = SimpleNamespace(refused=[], notes=[], files={}, changed=lambda: {target: "after"})
    monkeypatch.setattr(check, "ROOT", tmp_path)
    monkeypatch.setattr(check, "plan_family", lambda *_: plan)
    monkeypatch.setattr(check, "_formatted", lambda _: {})
    for name in ("_remap_na_proofs", "_follow_claim_sources", "_rewrite_doc_citations"):
        monkeypatch.setattr(check, name, lambda _: None)
    monkeypatch.setattr(check, "_snapshot", lambda _: {target: b"before"})

    def fail():
        raise failure("injected")

    monkeypatch.setattr(check, "_refresh_inventory", fail)
    with pytest.raises(failure):
        check.move("alpha", False)
    assert target.read_text() == "before"
