"""P15 regression checks."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import httpx
import vendor_openapi_specs as check


@pytest.mark.parametrize(
    "error", [FileNotFoundError("missing"), ValueError("bad json"), httpx.ConnectError("transport")]
)
@pytest.mark.parametrize("args,entry", [([], "vendor"), (["--check"], "check")])
def test_input_error_exit_code(monkeypatch, error, args, entry):
    def fail():
        raise error

    monkeypatch.setattr(check, entry, fail)
    assert check.main(args) == 2


@pytest.mark.parametrize("content", [None, "not json"])
def test_missing_or_invalid_vendored_file_is_mismatch(tmp_path, monkeypatch, content):
    import json

    monkeypatch.setattr(check, "VENDOR_DIR", tmp_path)
    monkeypatch.setattr(check, "MANIFEST", tmp_path / "manifest.json")
    pin = {"version": "1", "spec_url": "https://example.test/spec", "endpoints": []}
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "demo": {
                    "version": "1",
                    "source_url": pin["spec_url"],
                    "file": "demo.json",
                    "file_sha256": "unused",
                }
            }
        )
    )
    if content is not None:
        (tmp_path / "demo.json").write_text(content)
    monkeypatch.setattr(check, "pinned_services", lambda: {"demo": pin})
    assert check.main(["--check"]) == 1


def test_vendor_preserves_archived_fixture_without_fetch(tmp_path, monkeypatch):
    import json
    import shutil

    source = check.VENDOR_DIR
    original_manifest = json.loads(check.MANIFEST.read_text())
    entry = original_manifest["carrier-fabric"]
    shutil.copy(source / entry["file"], tmp_path / entry["file"])
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"carrier-fabric": entry}))
    original = (tmp_path / entry["file"]).read_bytes()
    monkeypatch.setattr(check, "VENDOR_DIR", tmp_path)
    monkeypatch.setattr(check, "MANIFEST", manifest)
    pin = dict(check.pinned_services()["carrier-fabric"])
    monkeypatch.setattr(check, "pinned_services", lambda: {"carrier-fabric": pin})

    class NoNetwork:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url):
            raise AssertionError("archived URL was fetched")

    monkeypatch.setattr(httpx, "Client", NoNetwork)
    assert check.vendor() == 0
    assert json.loads(manifest.read_text())["carrier-fabric"] == entry
    assert (tmp_path / entry["file"]).read_bytes() == original
    assert check.check() == []


def test_vendor_scrubs_description_mac_samples_without_changing_schema():
    import json

    sample = {
        "description": "Example device " + ":".join(["00", "11", "22", "33", "44", "55"]),
        "properties": {"address": {"type": "string", "pattern": "unchanged"}},
        "example": {"discard": True},
    }
    rendered = json.loads(check.render(sample))
    assert rendered["description"] == "Example device 02:00:5e:00:00:01"
    assert rendered["properties"] == sample["properties"]
    assert "example" not in rendered
