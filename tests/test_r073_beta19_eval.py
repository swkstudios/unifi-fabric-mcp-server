"""Bind model evidence to the served catalog, including tools added after the old run."""

import json
from pathlib import Path

from tests._tool_catalog import tools

FIXTURES = Path(__file__).parent / "fixtures" / "description_eval"


def test_model_baseline_covers_current_catalog():
    baseline = json.loads((FIXTURES / "baseline.json").read_text())
    names = {tool.name for tool in tools()}
    assert baseline["catalog_tools"] == len(names)
    assert set(baseline.get("catalog_names", ())) == names


def test_new_catalog_tools_have_selection_tasks():
    coverage = json.loads((FIXTURES / "catalog_additions.json").read_text())
    tasks = coverage["tasks"]
    assert {t["expected_tool"] for t in tasks} == set(coverage["introduced_tools"])
    catalog = {tool.name: tool for tool in tools()}
    for task in tasks:
        tool = catalog[task["expected_tool"]]
        assert set(tool.parameters.get("required", ())) <= set(task["required_args"])
        assert set(task["required_args"]) <= set(tool.parameters.get("properties", {}))
        assert task["expected_tool"] not in task["task"]


def test_report_records_exact_head_and_catalog_identity(monkeypatch):
    import hashlib

    from tests.test_description_eval import ev

    selection = {
        "tasks_sha256": "tasks",
        "catalog_tools": 1,
        "tools": {"new_tool": {"description": "The measured entry."}},
        "rows": [],
    }
    answers = {
        "model": "model",
        "protocol_sha256": ev.protocol_sha256(),
        "modes": {"search": {"runs": [1]}, "full": {"runs": [1]}},
        "tokens_total": 2,
        "tokens_by_mode": {"search": 1, "full": 1},
        "token_budget": 10,
    }
    monkeypatch.setattr(ev, "load_tasks", lambda: [])
    monkeypatch.setattr(ev, "tasks_sha256", lambda: "tasks")
    monkeypatch.setattr(ev, "selection_numbers", lambda *_: {})
    monkeypatch.setattr(ev, "_mode_report", lambda *_: {})
    monkeypatch.setattr(
        ev, "_git", lambda *args: "head" if args == ("rev-parse", "HEAD") else "base"
    )
    report = ev.build_report(selection, answers)
    assert report["measured_on"] == "head"
    assert report["catalog_names"] == ["new_tool"]
    encoded = json.dumps(
        selection["tools"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    assert report["catalog_sha256"] == hashlib.sha256(encoded.encode()).hexdigest()


def test_model_retry_uses_count_bound_without_sleep(monkeypatch):
    from tests.test_description_eval import ev

    calls = []

    class Reply:
        stdout = '{"is_error":true,"api_error_status":529,"result":"overloaded"}'
        returncode = 1

    monkeypatch.setattr(ev.subprocess, "run", lambda *a, **kw: calls.append(a) or Reply())
    if hasattr(ev, "time"):
        monkeypatch.setattr(
            ev.time, "sleep", lambda *_: (_ for _ in ()).throw(AssertionError("sleep"))
        )
    result = ev.call_model("prompt", "model", retries=2)
    assert len(calls) == 3
    assert result["error"] == "overloaded"


def test_model_baseline_matches_exact_advertised_entries():
    import hashlib

    baseline = json.loads((FIXTURES / "baseline.json").read_text())
    entries = {
        tool.name: {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": tool.parameters,
        }
        for tool in tools()
    }
    encoded = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert baseline.get("catalog_sha256") == hashlib.sha256(encoded.encode()).hexdigest()


def test_reply_example_echoes_the_actual_batch_task_id():
    from tests.test_description_eval import ev

    task = {"id": "added016", "task": "Choose the supplied tool."}
    batch = {"tasks": [task], "candidates": {"added016": ["candidate"]}, "tools": ["candidate"]}
    prompt = ev.build_prompt(batch, {"candidate": {"name": "candidate", "inputSchema": {}}})
    reply_example = prompt.split("Reply with only", 1)[1]
    assert '"id": "added016"' in reply_example


def test_missing_task_id_is_a_visible_protocol_failure(monkeypatch):
    from tests.test_description_eval import ev

    task = {
        "id": "added016",
        "family": "clients",
        "task": "Choose the supplied tool.",
        "expected_tool": "candidate",
        "required_args": {},
        "pair": None,
    }
    selection = {
        "tools": {"candidate": {"name": "candidate", "description": "A tool.", "inputSchema": {}}},
        "rows": [{"id": "added016", "top": ["candidate"]}],
        "family_of": {"candidate": "clients"},
        "tasks_sha256": "tasks",
    }
    monkeypatch.setattr(ev, "load_tasks", lambda: [task])
    calls = []

    def wrong_id(*args, **kwargs):
        calls.append(args)
        return {
            "tokens": 1,
            "error": None,
            "answers": {"t001": {"id": "t001", "tool": "candidate", "arguments": {}}},
        }

    monkeypatch.setattr(ev, "call_model", wrong_id)
    result = ev.run_llm(selection, "model", 1, 10000, 1)
    assert len(calls) == 2  # Each mode receives one answer; protocol failures are not retried.
    for mode in ev.MODES:
        error = result["modes"][mode]["runs"][0]["results"]["added016"]["error"]
        assert error and "added016" in error


def test_report_rejects_answers_from_a_different_protocol(monkeypatch):
    import pytest

    from tests.test_description_eval import ev

    selection = {
        "tasks_sha256": "tasks",
        "catalog_tools": 1,
        "tools": {"candidate": {"name": "candidate"}},
        "rows": [],
    }
    answers = {
        "model": "model",
        "protocol_sha256": "obsolete",
        "degraded": False,
        "modes": {"search": {"runs": [1]}, "full": {"runs": [1]}},
        "tokens_total": 2,
        "tokens_by_mode": {"search": 1, "full": 1},
        "token_budget": 10,
    }
    monkeypatch.setattr(ev, "load_tasks", lambda: [])
    monkeypatch.setattr(ev, "tasks_sha256", lambda: "tasks")
    monkeypatch.setattr(ev, "selection_numbers", lambda *_: {})
    monkeypatch.setattr(ev, "_mode_report", lambda *_: {})
    with pytest.raises(SystemExit, match="protocol"):
        ev.build_report(selection, answers)
