"""CD-L25: download remains an ordinary, verbatim GET after prepare becomes write-class."""

import base64

import httpx
import pytest

from tests.test_protect_camera_recording import BASE, CAMERA, Upstream, pcr, run
from unifi_fabric.read_only import is_write_request


@pytest.mark.parametrize("policy", ["deny", "dry-run"])
async def test_download_is_still_an_ordinary_get(monkeypatch, policy):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    monkeypatch.setenv("UNIFI_WRITE_EXCEPTIONS", "family:protect=deny")
    body = {"unknownFuture": [1, None, True]}
    up = Upstream(body)
    result = await run(
        up, pcr.export_edge_recording, CAMERA, "download", filename="edge-export.mp4"
    )
    assert result == body
    assert len(up.seen) == 1
    request = up.seen[0]
    assert (request.method, request.url.path) == ("GET", f"{BASE}/edge-recording/{CAMERA}/download")
    assert dict(request.url.params) == {"filename": "edge-export.mp4"}
    assert not is_write_request(request.method, str(request.url))


async def test_download_binary_fidelity_is_retained():
    raw = bytes(range(256))
    up = Upstream(
        lambda request: httpx.Response(200, content=raw, headers={"content-type": "video/mp4"})
    )
    result = await run(
        up, pcr.export_edge_recording, CAMERA, "download", filename="edge-export.mp4"
    )
    assert result == {
        "content_base64": base64.b64encode(raw).decode(),
        "content_type": "video/mp4",
        "size_bytes": len(raw),
    }
