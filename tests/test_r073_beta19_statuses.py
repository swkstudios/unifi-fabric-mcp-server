"""Description shortening preserves the literal result statuses of the prior catalog."""

import json
from pathlib import Path

from tests import test_cross_tool_invariants as cti
from tests._tool_catalog import tools_by_name


def test_description_status_contracts_survive_shortening():
    baseline = json.loads(
        (
            Path(__file__).parent / "fixtures/description_eval/beta19_status_contracts.json"
        ).read_text()
    )["tools"]
    catalog = tools_by_name()
    lost = {
        name: sorted(set(statuses) - set(cti._STATUS_RE.findall(catalog[name].description or "")))
        for name, statuses in baseline.items()
        if set(statuses) - set(cti._STATUS_RE.findall(catalog[name].description or ""))
    }
    assert not lost, lost
