"""Read-access prose must preserve the generic relay caveat."""

from scripts import gen_tools_doc as gen


def test_read_access_prose_excludes_mixed_relay(monkeypatch):
    monkeypatch.setattr(gen, "_family_index", lambda: {})
    text = "\n".join(gen._access_index_section([]))
    assert "state-changing GET routes" in text
    assert "readOnlyHint" in text
