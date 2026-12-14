"""Every current prose installation pin belongs to an intact registered generator region."""

from scripts import doc_blocks, prepare_release


def test_all_pin_documents_have_registered_intact_regions():
    for rel in prepare_release.pin_documents(prepare_release.ROOT):
        text = (prepare_release.ROOT / rel).read_text()
        assert doc_blocks.problems(rel, text) == [], rel
        prepare_release.render_marked_doc_pins(text, "9.9.9", rel)
