"""Network family served-description length gate."""

from __future__ import annotations

import json
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts" / "gen_deferred_catalog.py"


def test_network_served_descriptions_fit_1200_chars() -> None:
    spec = spec_from_file_location("p19_gen_deferred_catalog", GENERATOR)
    assert spec and spec.loader
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    catalog = json.loads(module.build())
    rows = [row for row in catalog["tools"] if row["family"] == "network"]
    assert len(rows) == 358
    over = {row["name"]: len(row["description"]) for row in rows if len(row["description"]) > 1200}
    assert not over, over
