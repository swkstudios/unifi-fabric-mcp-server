#!/usr/bin/env python3
"""Vendor the published UniFi OpenAPI specs that tests/test_spec_conformance.py validates against.

Every tool's outgoing requests are checked against the published contract, so the
contract has to live in the repository at a pinned version. This script fetches each
service's ``openapi.json`` at exactly the version pinned in the spec-drift baseline
(``tests/fixtures/spec_drift/baseline_snapshot.json``), so the vendored contract and the
drift watcher can never disagree about which version is current.

The ``example`` / ``examples`` annotation keywords are removed before writing. They carry
the publisher's sample values (public IP addresses, ASNs, IMEI-shaped numbers), which the
repository's fixture sanitizer rejects, and they play no part in validation. MAC
addresses embedded in descriptions are replaced with a synthetic documentation value.
``manifest.json`` records the source URL and the sha256 of the bytes as
published, so provenance stays checkable.

Usage (after advancing the baseline with ``scripts/check_spec_drift.py --live
--update-baseline``)::

    python scripts/vendor_openapi_specs.py           # re-vendor every service
    python scripts/vendor_openapi_specs.py --check   # verify files match the baseline pins

Exit codes: 0 = written / consistent, 1 = ``--check`` found a mismatch, 2 = input / fetch error.
Missing or malformed individual vendored files are --check mismatches (exit 1);
unreadable or malformed baseline/manifest inputs and transport failures exit 2.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from tools._spec_drift import (  # noqa: E402
    extract_service_endpoints,
    strip_example_annotations,
)

BASELINE = ROOT / "tests" / "fixtures" / "spec_drift" / "baseline_snapshot.json"
VENDOR_DIR = ROOT / "tests" / "fixtures" / "openapi"
MANIFEST = VENDOR_DIR / "manifest.json"


def vendored_name(service: str, version: str) -> str:
    return f"{service}-{version}.json"


def _sanitize_description_samples(value: Any) -> Any:
    """Replace sample hardware addresses in descriptions, retaining contract fields."""
    if isinstance(value, list):
        return [_sanitize_description_samples(item) for item in value]
    if isinstance(value, dict):
        return {
            key: re.sub(
                r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f])",
                lambda match: (
                    match.group() if int(match.group()[:2], 16) & 2 else "02:00:5e:00:00:01"
                ),
                child,
            )
            if key == "description" and isinstance(child, str)
            else _sanitize_description_samples(child)
            for key, child in value.items()
        }
    return value


def render(doc: Any) -> str:
    cleaned = _sanitize_description_samples(strip_example_annotations(doc))
    return json.dumps(cleaned, indent=1, ensure_ascii=False) + "\n"


def pinned_services() -> dict[str, dict[str, Any]]:
    return json.loads(BASELINE.read_text(encoding="utf-8"))["services"]


def vendor() -> int:
    manifest: dict[str, Any] = {}
    old_manifest = json.loads(MANIFEST.read_text())
    VENDOR_DIR.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=None, follow_redirects=True) as client:  # noqa: S113 -- await HTTP completion
        for name, pin in sorted(pinned_services().items()):
            if pin.get("archived"):
                entry = old_manifest[name]
                path = (VENDOR_DIR / entry["file"]).resolve()
                if (
                    not path.is_relative_to(VENDOR_DIR.resolve())
                    or entry["version"] != pin["version"]
                    or entry["source_url"] != pin["spec_url"]
                    or hashlib.sha256(path.read_bytes()).hexdigest() != entry["file_sha256"]
                ):
                    raise ValueError(f"invalid archived fixture: {name}")
                manifest[name] = entry
                continue
            resp = client.get(pin["spec_url"])
            if resp.status_code != 200:
                print(
                    f"ERROR: {name}: HTTP {resp.status_code} for {pin['spec_url']}", file=sys.stderr
                )
                return 2
            doc = resp.json()
            if extract_service_endpoints(doc) != pin["endpoints"]:
                print(
                    f"ERROR: {name} v{pin['version']} as published no longer matches the "
                    "baseline endpoint signatures; run check_spec_drift.py --live first",
                    file=sys.stderr,
                )
                return 2
            text = render(doc)
            fname = vendored_name(name, pin["version"])
            (VENDOR_DIR / fname).write_text(text, encoding="utf-8")
            transformed = "example/examples annotation keywords removed"
            if (
                text
                != json.dumps(strip_example_annotations(doc), indent=1, ensure_ascii=False) + "\n"
            ):
                transformed += "; description MAC samples sanitized"
            manifest[name] = {
                "version": pin["version"],
                "source_url": pin["spec_url"],
                "source_sha256": hashlib.sha256(resp.content).hexdigest(),
                "file": fname,
                "file_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "transform": transformed,
            }
            print(f"vendored {name} v{pin['version']} -> {fname}")
    for stale in VENDOR_DIR.glob("*.json"):
        if stale.name != MANIFEST.name and stale.name not in {m["file"] for m in manifest.values()}:
            stale.unlink()
            print(f"removed stale {stale.name}")
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


def check() -> list[str]:
    """Problems with the vendored set relative to the baseline pins (empty = consistent)."""
    problems: list[str] = []
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    pins = pinned_services()
    if set(manifest) != set(pins):
        problems.append(f"vendored services {sorted(manifest)} != pinned {sorted(pins)}")
    for name, pin in sorted(pins.items()):
        entry = manifest.get(name)
        if entry is None:
            continue
        if entry["version"] != pin["version"] or entry["source_url"] != pin["spec_url"]:
            problems.append(f"{name}: vendored v{entry['version']} != pinned v{pin['version']}")
            continue
        path = VENDOR_DIR / entry["file"]
        try:
            raw = path.read_bytes()
            doc = json.loads(raw)
        except (OSError, ValueError) as exc:
            problems.append(f"{name}: {entry['file']} is missing or malformed: {exc}")
            continue
        if hashlib.sha256(raw).hexdigest() != entry["file_sha256"]:
            problems.append(f"{name}: {entry['file']} sha256 differs from the manifest")
        if extract_service_endpoints(doc) != pin["endpoints"]:
            problems.append(f"{name}: {entry['file']} endpoints differ from the baseline")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="Verify, do not fetch.")
    args = parser.parse_args(argv)
    try:
        if args.check:
            problems = check()
            for p in problems:
                print(f"MISMATCH: {p}", file=sys.stderr)
            return 1 if problems else 0
        return vendor()
    except (OSError, ValueError, KeyError, TypeError, httpx.HTTPError) as exc:
        print(f"ERROR: could not read or fetch pinned specs: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
