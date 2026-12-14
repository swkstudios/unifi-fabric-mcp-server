"""Description tightening must retain the measured discovery coverage."""

import asyncio
import json
from pathlib import Path

from tests.test_description_eval import ev


def test_description_pass_preserves_before_selection_coverage():
    before = json.loads(
        (Path(__file__).parent / "fixtures/description_eval/beta19_before.json").read_text()
    )
    selection = asyncio.run(ev.run_selection())
    now = ev.selection_numbers(ev.load_tasks(), selection["rows"])["overall"]
    assert now["top5"] >= before["selection"]["overall"]["top5"]
    by_task = {row["id"]: row["top"] for row in selection["rows"]}
    assert "list_all_devices" in by_task["t004"]
    assert "list_traffic_matching_lists" in by_task["t063"]
