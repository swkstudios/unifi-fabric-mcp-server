"""Protect import tool description accurately describes its read-only operation."""

from pathlib import Path

from tests._tool_catalog import is_read, tools_by_name


def test_dw_g6_13_shared_drives_description() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "src/unifi_fabric/families/protect/registrar.py").read_text()
    doc = (root / "docs/TOOLS.md").read_text()
    description = "List only shared drives offered by a connected UniFi Video server or NAS."
    assert description in source
    assert description in doc
    tool = tools_by_name()["import_unifi_video_cameras"]
    assert description in tool.description
    assert is_read(tool)
