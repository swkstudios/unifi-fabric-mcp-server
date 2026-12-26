"""The tool-description eval: its task set, its committed baseline and its scoring.

The small-tier model part of the eval never runs here. These tests keep the 120-task set
honest (every family covered, weighted by tool count, at least 20 near-duplicate pairs, at least
60 tasks whose values the description must supply, an expected tool and its required arguments on
every task), keep the committed baseline tied to that task set, re-run the deterministic selection
(``search_tools``) against the committed floor, and test the scoring, batching and token-budget
code with fake answers.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests import test_cross_tool_invariants as cti
from tests._tool_catalog import tools, tools_by_name

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "eval_descriptions", ROOT / "scripts" / "eval_descriptions.py"
)
assert SPEC is not None and SPEC.loader is not None
ev = importlib.util.module_from_spec(SPEC)
sys.modules["eval_descriptions"] = ev
SPEC.loader.exec_module(ev)

TASKS = ev.load_tasks()
BASELINE = json.loads(ev.BASELINE.read_text())
HARD_CATEGORIES = {"enum_words", "unit", "similar_params", "implied", "body_shape"}


@pytest.fixture(scope="module")
def catalog():
    from tests._tool_catalog import tools

    return {t.name: t for t in tools()}


@pytest.fixture(scope="module")
def families():
    from unifi_fabric.families import build_family_index

    return build_family_index()


def test_task_set_has_120_unique_tasks():
    assert len(TASKS) == 120
    assert len({t["id"] for t in TASKS}) == 120
    assert len({t["task"] for t in TASKS}) == 120


def test_every_task_names_a_registered_tool_and_states_its_required_arguments(catalog):
    for task in TASKS:
        tool = catalog[task["expected_tool"]]
        props = tool.parameters.get("properties", {})
        required = set(tool.parameters.get("required", []))
        args = task["required_args"]
        assert required <= set(args), (task["id"], sorted(required - set(args)))
        assert set(args) <= set(props), (task["id"], sorted(set(args) - set(props)))


def test_tasks_do_not_embed_the_name_of_their_tool():
    leaks = [
        t["id"]
        for t in TASKS
        if " ".join(t["expected_tool"].split("_")).casefold() in t["task"].casefold()
        or t["expected_tool"] in t["task"]
    ]
    assert not leaks, leaks


def test_at_least_sixty_tasks_need_the_description_to_get_the_arguments_right():
    hard = [t for t in TASKS if t.get("hard")]
    assert len(hard) >= 60
    assert {t["hard"] for t in hard} <= HARD_CATEGORIES
    assert Counter(t["hard"] for t in hard).keys() == HARD_CATEGORIES  # every kind is present
    for task in hard:
        # a hard task asks for something beyond host, site and ids
        assert set(task["required_args"]) - {"host", "site"}, task["id"]


def test_family_of_every_task_matches_the_family_index(families):
    wrong = [t["id"] for t in TASKS if families.get(t["expected_tool"]) != t["family"]]
    assert not wrong, wrong


def test_every_family_has_a_task_and_the_share_follows_the_tool_count(families):
    tools_per_family = Counter(families.values())
    tasks_per_family = Counter(t["family"] for t in TASKS)
    total_tools = sum(tools_per_family.values())
    assert set(tasks_per_family) == set(tools_per_family), "a family has no task"
    for family, count in tools_per_family.items():
        want = len(TASKS) * count / total_tools
        assert abs(tasks_per_family[family] - want) <= 6, (family, tasks_per_family[family], want)
        assert abs(tasks_per_family[family] / len(TASKS) - count / total_tools) <= 0.05, family


def test_at_least_twenty_near_duplicate_pairs_of_two_different_tools():
    pairs: dict[str, list[dict]] = {}
    for task in TASKS:
        if task["pair"]:
            pairs.setdefault(task["pair"], []).append(task)
    assert len(pairs) >= 20
    for name, members in pairs.items():
        assert len(members) == 2, name
        assert members[0]["expected_tool"] != members[1]["expected_tool"], name


def test_baseline_belongs_to_this_task_set_and_this_protocol():
    assert BASELINE["tasks_sha256"] == ev.tasks_sha256(), (
        "tasks.json changed: re-measure and write the baseline"
    )
    assert BASELINE["model"] in ev.SMALL_TIER_MODELS
    assert BASELINE["runs"] == 3 and BASELINE["tasks"] == 120
    assert BASELINE["hard_tasks"] == sum(1 for t in TASKS if t.get("hard")) >= 60
    tokens = BASELINE["tokens"]
    assert tokens["total"] <= tokens["budget"] <= ev.TOKEN_BUDGET
    assert tokens["search_mode"] + tokens["full_mode"] == tokens["total"]
    overall = BASELINE["selection"]["overall"]
    assert overall["top1"] <= overall["top5"] <= overall["tasks"] == 120
    assert sum(f["tasks"] for f in BASELINE["selection"]["by_family"].values()) == 120
    for mode in ("search_mode", "full_mode"):
        report = BASELINE[mode]
        assert len(report["per_run_arguments"]) == 3
        for key in ("selection_accuracy", "argument_accuracy_end_to_end"):
            spread = report[key]
            assert spread["min"] <= spread["mean"] <= spread["max"]
            # Each endpoint and range is independently rounded to four decimals.
            # Integer display units avoid a binary-float epsilon at the one-unit
            # bound without accepting a discrepancy of two or more display units.
            assert (
                abs(
                    round(spread["range"] * 10_000)
                    - (round(spread["max"] * 10_000) - round(spread["min"] * 10_000))
                )
                <= 1
            )
        assert set(report["by_hard_category"]) == HARD_CATEGORIES


def test_the_baseline_shows_that_a_worse_description_lowers_the_score():
    worse = BASELINE["sensitivity_degraded_descriptions"]
    for mode in ("search_mode", "full_mode"):
        good = BASELINE[mode]["argument_accuracy_end_to_end"]["min"]
        bad = worse[mode]["argument_accuracy_end_to_end"]["max"]
        assert bad < good - 0.05, (mode, bad, good)


def test_selection_through_search_tools_stays_above_the_committed_floor():
    selection = asyncio.run(ev.run_selection())
    assert selection["tasks_sha256"] == BASELINE["tasks_sha256"]
    assert all(1 <= len(row["top"]) <= ev.TOP_N for row in selection["rows"])
    assert set(selection["tools"]) == set(selection["family_of"])
    now = ev.selection_numbers(TASKS, selection["rows"])["overall"]
    floor = BASELINE["selection"]["overall"]["top5"] - ev.CHECK_SLACK_TASKS
    assert now["top5"] >= floor, (now, floor, "a description change made tools harder to find")


@pytest.fixture(scope="module")
def fake_selection():
    tasks_by_family = {}
    for task in TASKS:
        tasks_by_family.setdefault(task["family"], []).append(task)
    tools, family_of = {}, {}
    for family, members in tasks_by_family.items():
        for task in members:
            name = task["expected_tool"]
            tools[name] = {
                "name": name,
                "description": f"Does {name}. Second sentence.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"x": {"type": "string", "description": "the x"}},
                },
            }
            family_of[name] = family
    for i in range(3):  # tools no task expects
        tools[f"other_{i}"] = {"name": f"other_{i}", "description": "Other.", "inputSchema": {}}
        family_of[f"other_{i}"] = "network"
    rows = [
        {"id": t["id"], "top": [t["expected_tool"], "other_0", "other_1", "other_2", "other_0"][:5]}
        for t in TASKS
    ]
    return {"rows": rows, "tools": tools, "family_of": family_of}


def test_search_batches_hold_tasks_of_one_family_with_their_own_candidates(fake_selection):
    batches = ev.make_batches(fake_selection, "search")
    seen = [t["id"] for b in batches for t in b["tasks"]]
    assert sorted(seen) == sorted(t["id"] for t in TASKS)
    for batch in batches:
        assert len(batch["tasks"]) <= ev.SEARCH_BATCH
        assert len({t["family"] for t in batch["tasks"]}) == 1
        for task in batch["tasks"]:
            assert batch["candidates"][task["id"]][0] == task["expected_tool"]
            assert set(batch["candidates"][task["id"]]) <= set(batch["tools"])


def test_full_batches_send_every_tool_of_the_family_once_and_no_candidate_limit(fake_selection):
    batches = ev.make_batches(fake_selection, "full")
    assert len(batches) == len({t["family"] for t in TASKS})
    for batch in batches:
        family = batch["tasks"][0]["family"]
        want = sorted(n for n, f in fake_selection["family_of"].items() if f == family)
        assert batch["tools"] == want
        assert all(v is None for v in batch["candidates"].values())


def test_the_prompt_lists_each_task_with_its_candidates_and_the_tools_once(fake_selection):
    batch = ev.make_batches(fake_selection, "search")[0]
    prompt = ev.build_prompt(batch, fake_selection["tools"])
    for task in batch["tasks"]:
        assert (
            f"{task['id']} | candidates: {', '.join(batch['candidates'][task['id']])} | " in prompt
        )
    for name in batch["tools"]:
        assert prompt.count(f'"name":"{name}"') == 1
    assert "any tool above" in ev.build_prompt(
        ev.make_batches(fake_selection, "full")[0], fake_selection["tools"]
    )
    assert "_meta" not in prompt and '"title"' not in prompt


def test_the_degraded_entry_keeps_the_name_and_loses_the_help():
    entry = {
        "name": "t",
        "description": "First sentence. Second one with details.",
        "inputSchema": {
            "type": "object",
            "properties": {"a": {"type": "string", "description": "help"}},
        },
    }
    worse = ev.degrade(entry)
    assert worse["name"] == "t" and worse["description"] == "First sentence."
    assert "description" not in json.dumps(worse["inputSchema"])
    assert worse["inputSchema"]["properties"]["a"] == {"type": "string"}


@pytest.mark.parametrize(
    ("expected", "got", "ok"),
    [
        ("Home UDM", "home udm", True),
        (5, "5", True),
        (5, 6, False),
        (True, True, True),
        (True, "true", False),
        ({"$contains": ["IoT", "30"]}, {"name": "iot", "vlan": 30}, True),
        ({"$contains": ["IoT", "30"]}, {"name": "iot"}, False),
        ({"$contains": []}, {"anything": 1}, True),
        ({"$subset": {"vlanId": 30, "name": "IoT"}}, {"vlanId": "30", "name": "iot", "x": 1}, True),
        ({"$subset": {"vlanId": 30}}, {"vlanId": 31}, False),
        ({"$subset": {"a": {"$subset": {"b": 1}}}}, {"a": {"b": 1, "c": 2}}, True),
        ({"$subset": {"a": 1}}, "not an object", False),
        ({"$any_of": ["unlock", "open"]}, "open", True),
        ({"$any_of": ["x", ["x"]]}, ["x"], True),
        (["high", "low"], ["low", "medium", "high"], True),
        (["high", "low"], ["high"], False),
    ],
)
def test_argument_values_are_compared_as_documented(expected, got, ok):
    assert ev.value_matches(expected, got) is ok


def test_parse_answers_reads_an_array_of_objects_by_task_id():
    reply = (
        'Here you go.\n```json\n[{"id": "t001", "tool": "list_networks",'
        ' "arguments": {"host": "h"}},'
        ' {"id": "t002", "tool": "get_x", "arguments": {"body": {"a": [1, 2]}}}]\n```'
    )
    found = ev.parse_answers(reply)
    assert set(found) == {"t001", "t002"}
    assert found["t002"]["arguments"] == {"body": {"a": [1, 2]}}
    assert ev.parse_answers('{"nope": 1}') == {}
    assert ev.parse_answers("no json at all") == {}


def test_a_tool_outside_the_offered_candidates_never_counts():
    task = {"expected_tool": "get_x", "required_args": {"host": "h"}}
    answer = {"tool": "get_x", "arguments": {"host": "h"}}
    assert ev.score_answer(task, answer, ["get_x", "get_y"]) == {"tool": True, "args": True}
    assert ev.score_answer(task, answer, None) == {"tool": True, "args": True}
    assert ev.score_answer(task, answer, ["get_y"]) == {"tool": False, "args": False}
    assert ev.score_answer(task, {"tool": "get_x", "arguments": {}}, ["get_x"]) == {
        "tool": True,
        "args": False,
    }
    assert ev.score_answer(task, None, ["get_x"]) == {"tool": False, "args": False}


def test_the_token_ledger_refuses_a_call_that_would_pass_the_budget():
    ledger = ev.Ledger(1000)
    assert ledger.reserve(600)
    assert not ledger.reserve(500)  # 600 reserved + 500 > 1000
    ledger.settle(600, 450)
    assert ledger.reserve(500) and ledger.spent == 450


# ---------------------------------------------------------------------------
# Bind model evidence to the served catalog, including tools added after the old run.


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


# ---------------------------------------------------------------------------
# Model eval retries only documented rate-limit and overload responses.


@pytest.mark.parametrize(
    "answer",
    [
        {"is_error": True, "api_error_status": 401, "result": "Invalid API key"},
        {
            "is_error": True,
            "api_error_status": 403,
            "result": "Rate limit information is forbidden",
        },
        {"is_error": True, "error": {"type": "invalid_request_error"}, "result": "Unknown model"},
        {"is_error": True, "result": "API Error: 400 invalid request"},
        {"is_error": True, "result": "unavailable"},
    ],
)
def test_permanent_model_error_returns_after_one_attempt(monkeypatch, answer):
    calls = []

    def run(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(stdout=json.dumps(answer), returncode=1)

    monkeypatch.setattr(ev.subprocess, "run", run)
    result = ev.call_model("prompt", "model", retries=2)
    assert len(calls) == 1
    assert result["error"]
    assert result["answers"] == {}


@pytest.mark.parametrize(
    "failure",
    [
        {"is_error": True, "api_error_status": 429, "result": "Rate limited"},
        {"is_error": True, "api_error_status": 529, "result": "Overloaded"},
        {"is_error": True, "error": {"type": "rate_limit_error"}, "result": "Try again"},
        {"is_error": True, "error": {"type": "overloaded_error"}, "result": "Try again"},
        {"is_error": True, "result": "API Error: 429 rate limit exceeded"},
        {"is_error": True, "result": "API Error: 529 overloaded"},
    ],
)
def test_transient_model_error_retries_real_call_then_stops_on_success(monkeypatch, failure):
    calls = []
    success = {
        "result": '[{"id":"t001","tool":"example","arguments":{}}]',
        "usage": {"input_tokens": 3},
    }

    def run(*args, **kwargs):
        calls.append(args)
        answer = failure if len(calls) == 1 else success
        return SimpleNamespace(stdout=json.dumps(answer), returncode=int(len(calls) == 1))

    monkeypatch.setattr(ev.subprocess, "run", run)
    result = ev.call_model("prompt", "model", retries=2)
    assert len(calls) == 2
    assert result["error"] is None
    assert result["answers"]["t001"]["tool"] == "example"
    assert result["tokens"] == 3


# ---------------------------------------------------------------------------
# Description tightening must retain the measured discovery coverage.


def test_description_pass_preserves_before_selection_coverage():
    from unifi_fabric import policy

    before = json.loads(
        (Path(__file__).parent / "fixtures/description_eval/beta19_before.json").read_text()
    )
    selection = asyncio.run(ev.run_selection())
    numbers = ev.selection_numbers(ev.load_tasks(), selection["rows"])
    opt_in_before = sum(
        before["selection"]["by_family"].get(family, {}).get("top5", 0)
        for family in policy.OPT_IN_FAMILIES
    )
    assert numbers["overall"]["top5"] >= before["selection"]["overall"]["top5"] - opt_in_before
    for family in policy.OPT_IN_FAMILIES:
        assert numbers["by_family"][family]["top5"] == 0
    by_task = {row["id"]: row["top"] for row in selection["rows"]}
    assert "list_all_devices" in by_task["t004"]
    assert "list_traffic_matching_lists" in by_task["t063"]


# ---------------------------------------------------------------------------
# Description shortening preserves the literal result statuses of the prior catalog.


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


@pytest.mark.parametrize("field", ["catalog_sha256", "tasks_sha256", "model", "degraded"])
def test_sensitivity_rejects_different_identity(monkeypatch, field):
    selection = {"tasks_sha256": "tasks", "catalog_tools": 0, "tools": {}, "rows": []}
    digest = ev.catalog_digest(selection)
    answers = {
        "model": "fixture",
        "protocol_sha256": ev.protocol_sha256(),
        "catalog_sha256": digest,
        "tasks_sha256": "tasks",
        "modes": {"search": {"runs": []}, "full": {"runs": []}},
        "tokens_total": 0,
        "tokens_by_mode": {"search": 0, "full": 0},
        "token_budget": 1,
    }
    degraded = dict(answers, degraded=True)
    degraded[field] = False if field == "degraded" else "wrong"
    monkeypatch.setattr(ev, "load_tasks", lambda: [])
    monkeypatch.setattr(ev, "tasks_sha256", lambda: "tasks")
    monkeypatch.setattr(ev, "selection_numbers", lambda *args: {})
    monkeypatch.setattr(ev, "_mode_report", lambda *args: {})
    with pytest.raises(SystemExit, match="sensitivity"):
        ev.build_report(selection, answers, degraded)


def test_normal_measurement_rejects_degraded_answers(monkeypatch):
    selection = {"tasks_sha256": "tasks", "catalog_tools": 0, "tools": {}, "rows": []}
    answers = {
        "model": "fixture",
        "protocol_sha256": ev.protocol_sha256(),
        "catalog_sha256": ev.catalog_digest(selection),
        "tasks_sha256": "tasks",
        "degraded": True,
        "modes": {"search": {"runs": []}, "full": {"runs": []}},
        "tokens_total": 0,
        "tokens_by_mode": {"search": 0, "full": 0},
        "token_budget": 1,
    }
    monkeypatch.setattr(ev, "load_tasks", lambda: [])
    monkeypatch.setattr(ev, "tasks_sha256", lambda: "tasks")
    monkeypatch.setattr(ev, "selection_numbers", lambda *args: {})
    monkeypatch.setattr(ev, "_mode_report", lambda *args: {})
    with pytest.raises(SystemExit, match="normal"):
        ev.build_report(selection, answers)


def test_baseline_uses_current_protocol_and_same_protocol_degraded_control():
    fixture = Path(__file__).parent / "fixtures/description_eval"
    report = json.loads((fixture / "baseline.json").read_text())
    assert report["protocol_sha256"] == ev.protocol_sha256()
    assert "historical_degraded_protocol_sha256" not in report
    assert "same tasks and protocol" in report["sensitivity_degraded_descriptions"]["what"]


def test_small_tier_runner_inference_and_agy_stream_parsing(monkeypatch):
    assert ev.infer_runner("claude-haiku-5-5") == "claude"
    assert ev.infer_runner("gemini-helium-xhigh") == "agy"
    assert ev.infer_runner("gpt-6-luna") == "codex"
    seen: list[tuple[list[str], str]] = []

    class Reply:
        returncode = 0
        stdout = (
            '{"event":"init","conversation_id":"c1"}\n'
            '{"event":"result","result":{"status":"SUCCESS",'
            '"response":"[{\\"id\\":\\"t1\\",\\"tool\\":\\"list_hosts\\",\\"arguments\\":{}}]",'
            '"usage":{"input_tokens":120,"output_tokens":30}}}\n'
        )

    def fake_run(cmd, *, input, **kw):
        seen.append((cmd, input))
        return Reply()

    monkeypatch.setattr(ev.subprocess, "run", fake_run)
    result = ev.call_model("prompt body", "gemini-helium-xhigh", retries=0)
    assert result["error"] is None
    assert result["tokens"] == 150
    assert result["answers"]["t1"]["tool"] == "list_hosts"
    assert seen[0][0][0] == "agy"
    payload = json.loads(seen[0][1])
    assert payload["event"] == "user"
    assert "prompt body" in payload["message"]["content"]


def test_codex_stream_parsing_and_error_handling(monkeypatch):
    item_line = json.dumps(
        {
            "type": "item.completed",
            "item": {
                "type": "agent_message",
                "text": json.dumps([{"id": "t2", "tool": "list_sites", "arguments": {}}]),
            },
        }
    )

    class Reply:
        returncode = 0
        stdout = (
            '{"type":"thread.started","thread_id":"th1"}\n'
            + item_line
            + '\n{"type":"turn.completed","usage":{"input_tokens":200,"output_tokens":40}}\n'
        )

    seen: list[list[str]] = []
    monkeypatch.setattr(ev.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or Reply())
    result = ev.call_model("prompt body", "gpt-6-luna", retries=0)
    assert result["error"] is None
    assert result["tokens"] == 240
    assert result["answers"]["t2"]["tool"] == "list_sites"
    assert seen[0][:2] == ["codex", "exec"]
