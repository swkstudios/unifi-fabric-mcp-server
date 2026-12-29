"""Read only visible, attributed examples and exercise the registered pagination tools."""

import hashlib
from pathlib import Path

import pytest

from scripts.markdown_blocks import adjacent_comments, scan, section_at
from unifi_fabric import server
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.registry import Registry

HOST_ID = "console-1"
SITE_ID = "aaaaaaaa-0000-4000-8000-000000000001"
PROXY = f"https://api.ui.com/v1/connector/consoles/{HOST_ID}/proxy/network/integration/v1"
SITE = f"{PROXY}/sites/{SITE_ID}"


def example(section: str, language: str, source: str) -> str:
    path = Path(source)
    text = (path.parents[1] / "docs/PAGINATION.md").read_text()
    fences, heads = scan(text)
    (block,) = [f for f in fences if section_at(heads, f.offset) == section]
    assert block.info == language
    pin = f"file:tests/{path.name}@sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"
    assert adjacent_comments(text, block.offset).strip() == (
        f"<!-- doc-provenance: source={pin} citation={pin} -->"
    )
    return block.body


@pytest.fixture
async def pagination_tools(monkeypatch):
    settings = Settings(api_key="synthetic", paginate_max_pages=1)
    client = UniFiClient(settings)
    monkeypatch.setattr(server, "_settings", settings)
    monkeypatch.setattr(server, "_client", client)
    registry = Registry(client)
    await registry.set_hosts([{"id": HOST_ID, "reportedState": {"hostname": "HQ"}}])
    await registry.set_sites(HOST_ID, [{"id": SITE_ID, "name": "Default"}])
    monkeypatch.setattr(server, "_registry", registry)
    try:
        yield server.mcp
    finally:
        await client.close()
