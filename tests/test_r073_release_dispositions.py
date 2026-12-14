"""Release-watch dispositions: one docs/COVERAGE.md row per reported build, the pinned rows
agree with the vendored spec manifest and LAST_AUDITED.md, and no row claims a capture.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COVERAGE = ROOT / "docs" / "COVERAGE.md"
LAST_AUDITED = ROOT / "LAST_AUDITED.md"
MANIFEST = ROOT / "tests" / "fixtures" / "openapi" / "manifest.json"

RELEASES = {
    "UniFi Network 11.1.47": "Superseded",
    "UniFi Network 11.1.56": "Superseded",
    "UniFi Network 11.1.58": "Superseded",
    "UniFi Network 11.1.61": "Pinned and audited",
    "UniFi Network 11.1.65": "Superseded",
    "UniFi Protect 7.4.110": "Superseded",
    "UniFi Protect 7.4.112": "Superseded",
    "UniFi Protect 7.4.114": "Pinned and audited",
    "UniFi Protect 7.4.118": "Superseded",
    "UniFi OS 6.1.7": "No release notes",
    "UniFi OS 6.1.11": "No release notes",
    "UniFi Access 4.3.25": "Not offered",
    "UniFi Access 4.3.31": "Not offered",
    "UniFi Access 4.3.32": "Not offered",
}


def _rows() -> dict[str, str]:
    text = COVERAGE.read_text(encoding="utf-8")
    start = text.index("### Release dispositions")
    section = text[start : text.index("\n### ", start + 1)]
    rows = {}
    for line in section.splitlines():
        if not line.startswith("| UniFi "):
            continue
        release, disposition = (cell.strip() for cell in line.strip("|").split("|"))
        name = release.split(" (")[0]
        assert name not in rows, f"duplicate disposition row for {name}"
        rows[name] = disposition
    return rows


def test_every_reported_build_has_one_disposition_row() -> None:
    rows = _rows()
    assert set(rows) == set(RELEASES)
    for name, lead in RELEASES.items():
        assert rows[name].startswith(lead), name


def test_pinned_rows_match_the_manifest_and_last_audited() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    audited = LAST_AUDITED.read_text(encoding="utf-8").splitlines()
    rows = _rows()
    for product, key, surface in (
        ("Network", "network", "| Network Integration API |"),
        ("Protect", "protect", "| Protect |"),
    ):
        pinned = manifest[key]["version"]
        own = {n: d for n, d in rows.items() if n.startswith(f"UniFi {product} ")}
        assert [n for n, d in own.items() if d.startswith("Pinned")] == [
            f"UniFi {product} {pinned}"
        ]
        assert f"| {pinned} |" in next(ln for ln in audited if ln.startswith(surface))
        for name, disposition in own.items():
            # A superseded build names the pin that supersedes it.
            assert pinned in disposition, name


def test_no_row_claims_a_live_capture() -> None:
    for name, disposition in _rows().items():
        if disposition.startswith("Pinned and audited"):
            assert "Live capture: pending" in disposition, name
        else:
            assert "pending" not in disposition, name
        assert "captured" not in disposition.lower(), name
