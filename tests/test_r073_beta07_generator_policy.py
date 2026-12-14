"""C4c: generator-authored scope prose points to the complete action-GET registry."""

from scripts import gen_tools_doc as generator


def test_generated_connector_scope_points_to_all_action_gets(monkeypatch):
    monkeypatch.setattr(generator, "_family_index", lambda: {})
    monkeypatch.setattr(
        generator, "_connector_typed_writes", lambda tools, families: ["sample_typed_write"]
    )
    before = generator.DOCS_PATH.read_bytes()
    rendered = generator.render_markdown([])
    scope = next(line for line in rendered.splitlines() if line.startswith("**Scope.**"))
    assert "see `fabric_connector_get` for all four registered action GETs" in scope
    assert "Protect camera `enable-control` / `disable-control`" not in scope
    assert generator.DOCS_PATH.read_bytes() == before
