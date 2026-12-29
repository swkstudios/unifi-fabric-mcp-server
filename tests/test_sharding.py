"""The shard partition (scripts/shard_partition.py), its verifier and the --shard plugin."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from tests import _sharding

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "shard_partition", ROOT / "scripts" / "shard_partition.py"
)
assert _spec and _spec.loader
part = importlib.util.module_from_spec(_spec)
sys.modules.setdefault(_spec.name, part)
_spec.loader.exec_module(part)


def test_rerun_shards_lists_only_shards_kept_from_a_later_attempt():
    """Issue 962 F8: a shard counted from attempt 2 or later is named in the aggregate."""
    reports = [{"k": 1, "attempt": "1"}, {"k": 2, "attempt": "2"}, {"k": 3, "attempt": 3}]
    assert part.rerun_shards(reports) == [(2, 2), (3, 3)]
    assert part.rerun_shards([{"k": 1, "attempt": "1"}]) == []


N = 4
COMMIT = "a" * 40
IDS = [f"tests/test_mod_{i % 7}.py::test_case[{i}]" for i in range(200)]


SUITE_NAME = "test"
RUN = "7"
IDENTITY = {"python": "3.12.1", "dist_sha256": "d" * 64, "count": 87}


def make_reports(ids=IDS, n=N, commit=COMMIT, suite=SUITE_NAME):
    """Consistent shard reports for ``ids`` (what the plugin would write)."""
    placement = part.assign(ids, {}, n)
    digest = part.ids_digest(ids)
    reports = []
    for k in range(1, n + 1):
        selected = [i for i in ids if placement[i] == k]
        reports.append(
            {
                "format": 1,
                "suite": suite,
                "k": k,
                "n": n,
                "commit": commit,
                "run": RUN,
                "attempt": "1",
                "full_sha256": digest,
                "groups": [f"group-{k}"],
                "selected": selected,
                "outcomes": {i: "passed" for i in selected},
                "identity": dict(IDENTITY),
                "lock_errors": [],
            }
        )
    return reports


ANCHOR_IDENTITY = {"identity": dict(IDENTITY), "lock_errors": []}


def check(reports, ids=IDS, n=N, coverage=None, commit=COMMIT, **options):
    coverage = [f"s{k}/.coverage" for k in range(1, n + 1)] if coverage is None else coverage
    options = {"suite": SUITE_NAME, "run": RUN, **options}
    return part.verify(ids, reports, n=n, commit=commit, coverage_files=coverage, **options)


def check_locked(reports, anchor=ANCHOR_IDENTITY, **options):
    return check(reports, require_identity=True, anchor_identity=anchor, **options)


# -- assign: determinism, stability, groups, balance ------------------------------------


def test_assign_is_deterministic_and_covers_every_unit():
    first = part.assign(IDS, {}, N)
    assert first == part.assign(reversed(IDS), {}, N)
    assert set(first) == set(IDS)
    assert set(first.values()) <= set(range(1, N + 1))
    assert len(set(first.values())) == N  # 200 units reach every shard


def test_assign_uses_the_documented_hash():
    unit = "tests/test_x.py::test_y"
    expected = int(hashlib.sha256(("unifi-shard-v1:" + unit).encode()).hexdigest(), 16) % 5 + 1
    assert part.assign([unit], {}, 5) == {unit: expected}


def test_adding_one_unit_moves_only_that_unit():
    before = part.assign(IDS, {}, N)
    after = part.assign([*IDS, "tests/test_new.py::test_added"], {}, N)
    assert {u: s for u, s in after.items() if u != "tests/test_new.py::test_added"} == before


def test_heavy_units_go_longest_first_with_name_tie_break():
    weights = {"b": 100, "a": 100, "c": 50, "d": 10}
    placed = part.assign(["a", "b", "c", "d", "light"], weights, 2)
    # a and b weigh the same, so the name orders them: a takes shard 1, b the empty shard 2.
    # c then finds both at 100 and takes the lower number; d takes the lighter shard 2.
    assert (placed["a"], placed["b"], placed["c"], placed["d"]) == (1, 2, 1, 2)
    assert placed["light"] == part.hash_shard("light", 2)


def test_the_committed_heavy_list_spreads_its_units_and_names_real_tests():
    weights = _sharding.heavy_weights()
    assert {
        "catalog-contract",
        "secret-argument-echo",
    } <= set(weights)
    placed = part.assign(weights, weights, N)
    assert len(set(placed.values())) == N or len(weights) < N
    assert placed[max(weights, key=weights.get)] == 1  # the longest unit leads
    # The private tree names every unit. The public tree shares the heavy list but not the
    # private-only tests the transform removes, so a unit whose test
    # is gone there is a stale entry, which costs balance only, never correctness.
    # joined at runtime: the public tree strips the transform, so a literal path would fail
    # the removed-file reference check there
    private_tree = (ROOT / "scripts" / ("public_release_" + "transform.sh")).is_file()
    all_tests = "".join(p.read_text() for p in (ROOT / "tests").glob("test_*.py"))
    for unit in weights:
        if "::" in unit:
            path, _, name = unit.partition("::")
            if not private_tree and not (ROOT / path).is_file():
                continue
            assert name.split("[")[0] in (ROOT / path).read_text(), unit
        elif private_tree:
            assert (
                f'xdist_group("{unit}")' in all_tests or f'xdist_group(name="{unit}")' in all_tests
            ), unit


@pytest.mark.parametrize("text", ["0/4", "5/4", "1/0", "a/4", "1", "1/4/5", "-1/4", ""])
def test_parse_shard_refuses_a_malformed_shard(text):
    with pytest.raises(ValueError):
        part.parse_shard(text)
    assert part.parse_shard("2/4") == (2, 4)


# -- verify: the proof holds, and every defect fails it ----------------------------------


def test_a_complete_proof_passes():
    assert check(make_reports()) == []


def test_negative_dropped_shard():
    reports = make_reports()[:-1]
    errors = check(reports)
    assert any("expected 4 shard reports" in e for e in errors)
    assert any("shard 4/4 appears 0 times" in e for e in errors)
    assert any("ids missing from every shard" in e for e in errors)


def test_negative_empty_shard():
    reports = make_reports()
    victim = reports[1]
    victim["selected"], victim["outcomes"] = [], {}
    errors = check(reports)
    assert any("shard 2 selected nothing" in e for e in errors)
    assert any("ids missing from every shard" in e for e in errors)


def test_negative_duplicate_id_in_two_shards():
    reports = make_reports()
    dup = reports[0]["selected"][0]
    reports[1]["selected"].append(dup)
    reports[1]["outcomes"][dup] = "passed"
    errors = check(reports)
    assert any("repeats ids of another shard" in e and dup in e for e in errors)


def test_negative_duplicate_id_inside_one_shard():
    reports = make_reports()
    reports[0]["selected"].append(reports[0]["selected"][0])
    assert any("more than once" in e for e in check(reports))


def test_negative_extra_id_is_listed():
    reports = make_reports()
    reports[2]["selected"].append("tests/test_ghost.py::test_extra")
    reports[2]["outcomes"]["tests/test_ghost.py::test_extra"] = "passed"
    errors = check(reports)
    assert any("not in the anchor list" in e and "test_ghost.py::test_extra" in e for e in errors)


def test_negative_missing_id_is_listed():
    reports = make_reports()
    lost = reports[3]["selected"].pop()
    del reports[3]["outcomes"][lost]
    errors = check(reports)
    assert any("ids missing from every shard" in e and lost in e for e in errors)


def test_negative_hash_mismatch():
    reports = make_reports()
    reports[1]["full_sha256"] = "0" * 64
    assert any("shard 2: full-list hash differs" in e for e in check(reports))


def test_negative_anchor_differs_from_what_the_shards_collected():
    errors = check(make_reports(), ids=[*IDS, "tests/test_late.py::test_new"])
    assert any("hash differs" in e for e in errors)
    assert any("test_late.py::test_new" in e for e in errors)


def test_negative_failing_test():
    reports = make_reports()
    victim = reports[0]["selected"][3]
    reports[0]["outcomes"][victim] = "failed"
    assert any("did not pass or skip" in e and victim in e for e in check(reports))


def test_negative_selected_test_never_ran():
    reports = make_reports()
    victim = reports[0]["selected"][3]
    del reports[0]["outcomes"][victim]
    assert any("no outcome" in e and victim in e for e in check(reports))


def test_negative_executed_outside_the_selection():
    reports = make_reports()
    reports[0]["outcomes"][reports[1]["selected"][0]] = "passed"
    assert any("outside the selection" in e for e in check(reports))


def test_negative_incomplete_outcome():
    reports = make_reports()
    reports[0]["outcomes"][reports[0]["selected"][0]] = "incomplete"
    assert any("did not pass or skip" in e for e in check(reports))


def test_negative_missing_coverage_file():
    errors = check(make_reports(), coverage=[".coverage"] * 3)
    assert any("expected 4 coverage data files, found 3" in e for e in errors)
    assert any("found 5" in e for e in check(make_reports(), coverage=[".coverage"] * 5))


def test_negative_repeated_shard_number_and_wrong_n_commit_run():
    reports = make_reports()
    reports[3]["k"] = 3
    errors = check(reports)
    assert any("two reports for attempt 1" in e for e in errors)
    assert any("shard 4/4 appears 0 times" in e for e in errors)
    reports = make_reports()
    reports[0]["n"] = 8
    assert any("report an n other than 4" in e for e in check(reports))
    reports = make_reports()
    reports[1]["commit"] = "b" * 40
    assert any("commit other than" in e for e in check(reports))
    mixed = reports_with(commit="c")
    assert any("disagree on commit" in e for e in check(mixed, commit=None))


def test_negative_uniform_wrong_n_on_every_leg():
    # Matrix, reports and each report's n agree with one another (3) but not with the
    # constant (4): the verifier takes N from its argument only.
    three = make_reports(n=3)
    assert check(three, n=3) == []
    errors = check(three, n=4)
    assert any("expected 4 shard reports, found 3" in e for e in errors)
    assert any("shard 4/4 appears 0 times" in e for e in errors)
    assert any("report an n other than 4" in e for e in errors)
    # ... and the other way: the constant says 3, four legs ran.
    assert any("expected 3 shard reports, found 4" in e for e in check(make_reports(), n=3))


def test_negative_stale_attempt_report():
    reports = make_reports()
    stale = copy.deepcopy(reports[1])
    stale["attempt"] = "1"
    stale["selected"] = stale["selected"][:-1]  # an older attempt that ran less
    for r in reports:
        r["attempt"] = "2"
    # The newest attempt per shard counts; the older report of shard 2 is dropped.
    assert check(reports + [stale]) == []
    # A shard whose only report is from another run is rejected, not counted.
    other = make_reports()
    other[2]["run"] = "6"
    errors = check(other)
    assert any("is from run '6', not '7'" in e for e in errors)
    assert any("expected 4 shard reports, found 3" in e for e in errors)
    # The stale attempt can never stand in for a missing newest one: a report without an
    # attempt is rejected too, and two reports of one attempt are a defect.
    missing = make_reports()
    del missing[0]["attempt"]
    assert any("has no run attempt" in e for e in check(missing))
    twice = make_reports()
    assert any("two reports for attempt 1" in e for e in check(twice + [copy.deepcopy(twice[0])]))


def test_a_newer_attempt_replaces_a_failed_older_one():
    reports = make_reports()
    old = copy.deepcopy(reports[0])
    old["outcomes"][old["selected"][0]] = "failed"
    for r in reports:
        r["attempt"] = "2"
    assert check([old, *reports]) == []


def test_negative_cross_suite_artifact():
    reports = make_reports()
    reports[2] = make_reports(suite="locked-suite")[2]
    errors = check(reports)
    assert any("is for suite 'locked-suite', not 'test'" in e for e in errors)
    assert any("expected 4 shard reports, found 3" in e for e in errors)
    assert any("shard 3/4 appears 0 times" in e for e in errors)


@pytest.mark.parametrize("outcome", ["failed", "error", "incomplete"])
def test_negative_failed_outcome_in_any_report(outcome):
    reports = make_reports()
    reports[2]["outcomes"][reports[2]["selected"][1]] = outcome
    assert any("did not pass or skip" in e for e in check(reports))


def test_xfailed_and_xpassed_are_not_defects():
    reports = make_reports()
    reports[0]["outcomes"][reports[0]["selected"][0]] = "xfailed"
    reports[1]["outcomes"][reports[1]["selected"][0]] = "xpassed"
    assert check(reports) == []


def test_negative_split_xdist_group():
    reports = make_reports()
    reports[0]["groups"] = ["shared-group", "group-1"]
    reports[2]["groups"] = ["shared-group", "group-3"]
    errors = check(reports)
    assert any(
        "xdist_group names that span two shards: " in e and "shared-group" in e for e in errors
    )


def test_outcome_totals_are_summed_over_the_kept_reports():
    reports = make_reports()
    reports[0]["outcomes"][reports[0]["selected"][0]] = "skipped"
    reports[1]["outcomes"][reports[1]["selected"][0]] = "xfailed"
    total = part.totals(reports)
    assert total["total"] == len(IDS)
    assert total["skipped"] == 1 and total["xfailed"] == 1
    assert total["passed"] == len(IDS) - 2
    record = part.proof(IDS, reports, N, COMMIT, SUITE_NAME, RUN)
    assert record["totals"] == total and record["suite"] == SUITE_NAME
    assert sum(s["totals"]["total"] for s in record["shards"]) == len(IDS)


# -- environment identity (a locked suite) ----------------------------------------------------


def test_proof_record_carries_ok_and_errors():
    reports = make_reports()
    clean = part.proof(IDS, reports, N, COMMIT, SUITE_NAME, RUN)
    assert clean["ok"] is True and clean["errors"] == []
    failed = part.proof(
        IDS, reports, N, COMMIT, SUITE_NAME, RUN, errors=["shard 2 selected nothing"]
    )
    assert failed["ok"] is False and failed["errors"] == ["shard 2 selected nothing"]


def test_identity_that_matches_everywhere_passes():
    assert check_locked(make_reports()) == []


def test_negative_identity_mismatch_between_shards():
    reports = make_reports()
    reports[1]["identity"] = {**IDENTITY, "dist_sha256": "e" * 64}
    assert any("identity differs" in e for e in check_locked(reports))
    other_python = make_reports()
    other_python[3]["identity"] = {**IDENTITY, "python": "3.12.2"}
    assert any("identity differs" in e for e in check_locked(other_python))


def test_negative_anchor_identity_differs_from_the_shards():
    anchor = {"identity": {**IDENTITY, "count": 88}, "lock_errors": []}
    assert any("identity differs" in e for e in check_locked(make_reports(), anchor=anchor))


def test_negative_identity_missing():
    reports = make_reports()
    del reports[2]["identity"]
    assert any("shards 3 carry no environment identity" in e for e in check_locked(reports))
    assert any(
        "anchor carries no environment identity" in e
        for e in check_locked(make_reports(), anchor=None)
    )
    no_lock_check = make_reports()
    del no_lock_check[0]["lock_errors"]
    assert any("did not check its environment" in e for e in check_locked(no_lock_check))


def test_negative_a_shard_that_differs_from_the_lock():
    reports = make_reports()
    reports[0]["lock_errors"] = ["httpx is 0.28.0, the lock pins 0.28.1"]
    assert any("shard 1 differs from the lock" in e for e in check_locked(reports))
    anchor = {
        "identity": dict(IDENTITY),
        "lock_errors": ["extra==1 is installed but not in the lock"],
    }
    assert any(
        "anchor differs from the lock" in e for e in check_locked(make_reports(), anchor=anchor)
    )


def test_the_unlocked_suite_does_not_demand_an_identity():
    reports = make_reports()
    for r in reports:
        del r["identity"]
    assert check(reports) == []


def reports_with(**changes):
    reports = make_reports()
    reports[0].update(changes)
    return reports


# -- check_needs: the exact toJson(needs) shapes -----------------------------------------

REQUIRED = ("test-shard", "test-collect")


def needs(**results):
    return {job: {"result": r, "outputs": {}} for job, r in results.items()}


def test_needs_all_success_passes():
    assert (
        part.check_needs(needs(**{"test-shard": "success", "test-collect": "success"}), REQUIRED)
        == []
    )


@pytest.mark.parametrize("bad", ["failure", "cancelled", "skipped", None])
def test_negative_a_shard_matrix_that_did_not_succeed(bad):
    # A matrix reports failure or cancelled when any leg does; skipped and a missing
    # result must fail as well.
    shapes = needs(**{"test-shard": bad, "test-collect": "success"})
    if bad is None:
        shapes["test-shard"] = {"outputs": {}}
    errors = part.check_needs(shapes, REQUIRED)
    assert errors and "test-shard" in errors[0]


def test_negative_a_missing_job_and_a_malformed_entry():
    assert part.check_needs(needs(**{"test-shard": "success"}), REQUIRED)
    assert part.check_needs({"test-shard": "success", "test-collect": None}, REQUIRED)


def test_negative_cancelled_collect_anchor():
    shapes = needs(**{"test-shard": "success", "test-collect": "cancelled"})
    assert part.check_needs(shapes, REQUIRED)


# -- parse_collect_only ------------------------------------------------------------------


def test_parse_collect_only_keeps_ids_with_spaces_and_drops_the_summary():
    text = textwrap.dedent(
        """\
        tests/test_a.py::test_one[a b]
        tests/test_a.py::TestC::test_two

        2 tests collected in 0.10s
        """
    )
    assert part.parse_collect_only(text) == [
        "tests/test_a.py::test_one[a b]",
        "tests/test_a.py::TestC::test_two",
    ]


# -- the plugin, against a small real suite ----------------------------------------------

SUITE = {
    "test_alpha.py": """
        import pytest
        pytestmark = pytest.mark.xdist_group("alpha-group")
        @pytest.mark.parametrize("i", range(5))
        def test_a(i):
            assert True
    """,
    "test_beta.py": """
        import pytest
        @pytest.mark.parametrize("i", range(9))
        def test_b(i):
            assert i != 99
        @pytest.mark.xdist_group(name="beta-group")
        def test_grouped():
            pass
        def test_skipped():
            pytest.skip("x")
        @pytest.mark.slow
        def test_deselected_by_marker():
            pass
    """,
    "test_gamma.py": """
        def test_c1(): pass
        def test_c2(): pass
        def test_c3(): pass
    """,
}


@pytest.fixture
def suite(tmp_path):
    for name, body in SUITE.items():
        (tmp_path / name).write_text(textwrap.dedent(body))
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    slow\n    tls\naddopts = -m 'not slow'\n"
    )
    return tmp_path


def run_pytest(cwd, *args, check=True, cache=False):
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"PYTEST_ADDOPTS", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"}
        and not k.endswith("_COLLECT_DIR")
        and not k.startswith(("COVERAGE_", "COV_CORE_"))
    }
    env.update(PYTHONPATH=str(ROOT), GITHUB_RUN_ID=RUN, GITHUB_RUN_ATTEMPT="1")
    result = subprocess.run(  # noqa: S603 - this interpreter, test-built arguments
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "tests._sharding",
            *(["-o", f"cache_dir={cwd / '.cache'}"] if cache else ["-p", "no:cacheprovider"]),
            *args,
        ],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if check:
        assert result.returncode == 0, result.stdout + result.stderr
    return result


def collected(cwd, *args):
    out = run_pytest(cwd, "--collect-only", "-q", *args).stdout
    return part.parse_collect_only(out)


def test_the_plugin_is_inert_without_shard(suite):
    plain = collected(suite)
    assert len(plain) == len(set(plain)) == 5 + 9 + 1 + 1 + 3
    assert not any("test_deselected_by_marker" in i for i in plain)
    assert (
        run_pytest(
            suite, "--collect-only", "-q", "--shard-report", "x.json", check=False
        ).returncode
        == 4
    )


def test_shards_are_disjoint_complete_and_never_split_a_group(suite):
    plain = collected(suite)
    shards = [collected(suite, "--shard", f"{k}/3") for k in (1, 2, 3)]
    assert sorted(i for s in shards for i in s) == sorted(plain)
    assert all(shards)
    alpha = [{i for i in s if "test_alpha.py" in i} for s in shards]
    assert sorted(len(a) for a in alpha) == [0, 0, 5]  # one group, one shard
    assert collected(suite, "--shard", "2/3") == shards[1]  # deterministic


def test_a_bad_shard_is_a_usage_error(suite):
    for bad in ("0/3", "4/3", "x"):
        result = run_pytest(suite, "--collect-only", "-q", "--shard", bad, check=False)
        assert result.returncode == 4
        assert "--shard" in result.stderr


def shard_args(k, n, report):
    return ["--shard", f"{k}/{n}", "--shard-suite", SUITE_NAME, "--shard-report", str(report)]


def verify_args(**options):
    return {"n": 3, "suite": SUITE_NAME, "run": RUN, **options}


@pytest.mark.parametrize(
    "workers", [[], ["-n", "2", "--dist", "loadgroup", "--max-worker-restart=0"]]
)
def test_reports_pass_the_verifier_end_to_end(suite, workers):
    anchor = collected(suite)
    reports = []
    for k in (1, 2, 3):
        path = suite / f"r{k}.json"
        run_pytest(suite, "-q", *workers, *shard_args(k, 3, path))
        reports.append(json.loads(path.read_text()))
    assert part.verify(anchor, reports, coverage_files=["a", "b", "c"], **verify_args()) == []
    assert {o for r in reports for o in r["outcomes"].values()} == {"passed", "skipped"}
    assert all("@" not in i for r in reports for i in r["selected"] + list(r["outcomes"]))
    # Every report is bound to its run and carries the group names and the environment.
    assert {(r["suite"], r["run"], r["attempt"]) for r in reports} == {(SUITE_NAME, RUN, "1")}
    assert sorted(g for r in reports for g in r["groups"]) == ["alpha-group", "beta-group"]
    assert len({json.dumps(r["identity"], sort_keys=True) for r in reports}) == 1
    assert isinstance(reports[0]["lock_errors"], list)
    # Dropping one shard's report, a failing test or a wrong N must fail the same proof.
    assert part.verify(anchor, reports[:2], **verify_args())
    broken = copy.deepcopy(reports)
    broken[0]["outcomes"][broken[0]["selected"][0]] = "failed"
    assert part.verify(anchor, broken, **verify_args())
    assert part.verify(anchor, reports, **verify_args(n=4))
    assert part.verify(anchor, reports, **verify_args(suite="locked-suite"))


def test_a_report_needs_a_suite_and_a_shard(suite):
    path = suite / "r.json"
    result = run_pytest(suite, "-q", "--shard", "1/1", "--shard-report", str(path), check=False)
    assert result.returncode == 4 and "--shard-suite" in result.stderr
    result = run_pytest(suite, "-q", "--shard-suite", "test", check=False)
    assert result.returncode == 4


def test_a_failing_test_is_recorded_as_failed(suite):
    (suite / "test_beta.py").write_text("def test_b():\n    assert False\n")
    path = suite / "r.json"
    result = run_pytest(suite, "-q", *shard_args(1, 1, path), check=False)
    assert result.returncode == 1
    report = json.loads(path.read_text())
    assert "failed" in report["outcomes"].values()
    anchor = collected(suite)
    assert part.verify(anchor, [report], **verify_args(n=1))


def test_setup_errors_and_xfail_outcomes_are_recorded(suite):
    (suite / "test_beta.py").write_text(
        textwrap.dedent(
            """
            import pytest
            @pytest.fixture
            def broken():
                raise RuntimeError("setup")
            def test_error(broken): pass
            @pytest.mark.xfail
            def test_expected(): assert False
            @pytest.mark.xfail
            def test_unexpected(): pass
            """
        )
    )
    path = suite / "r.json"
    run_pytest(suite, "-q", *shard_args(1, 1, path), check=False)
    outcomes = {
        i.rsplit("::", 1)[1]: o for i, o in json.loads(path.read_text())["outcomes"].items()
    }
    assert outcomes["test_error"] == "error"
    assert outcomes["test_expected"] == "xfailed"
    assert outcomes["test_unexpected"] == "xpassed"


def test_command_line_verify_exits_nonzero_on_a_defect(suite):
    anchor_file = suite / "anchor.txt"
    anchor_file.write_text("\n".join(collected(suite)))
    reports = suite / "reports"
    reports.mkdir()
    for k in (1, 2, 3):
        path = reports / f"r{k}.json"
        run_pytest(suite, "-q", *shard_args(k, 3, path))
        data = json.loads(path.read_text())
        data["lock_errors"] = []  # the dev checkout need not be the locked set
        path.write_text(json.dumps(data))
    cov = suite / "cov"
    for k in (1, 2, 3):
        (cov / f"s{k}").mkdir(parents=True)
        (cov / f"s{k}" / ".coverage").write_text("x")
    identity = suite / "anchor-identity.json"
    identity.write_text(
        json.dumps(
            {
                "identity": json.loads((reports / "r1.json").read_text())["identity"],
                "lock_errors": [],
            }
        )
    )
    proof_file = suite / "proof.json"
    base = [
        sys.executable,
        str(ROOT / "scripts" / "shard_partition.py"),
        "verify",
        "--anchor",
        str(anchor_file),
        "--reports",
        str(reports),
        "--shards",
        "3",
        "--job-total",
        "3",
        "--suite",
        SUITE_NAME,
        "--run-id",
        RUN,
        "--coverage",
        str(cov),
        "--locked",
        "--anchor-identity",
        str(identity),
        "--proof",
        str(proof_file),
    ]

    def run(args):
        return subprocess.run(args, capture_output=True, text=True, check=False)  # noqa: S603

    ok = run(base)
    assert ok.returncode == 0, ok.stderr
    record = json.loads(proof_file.read_text())
    assert record["totals"]["total"] == len(collected(suite)) and record["totals"]["passed"]
    assert record["suite"] == SUITE_NAME and len(record["shards"]) == 3
    assert record["shards"][0]["identity"]["dist_sha256"]
    assert record["ok"] is True and record["errors"] == []

    # N comes from the argument: a uniformly wrong N, a wrong matrix size, a wrong suite.
    def with_value(flag, value):
        args = list(base)
        args[args.index(flag) + 1] = value
        return args

    assert run(with_value("--shards", "4")).returncode == 1
    failed = json.loads(proof_file.read_text())  # a failed proof is recorded, not omitted
    assert failed["ok"] is False
    assert any("the matrix has 3 jobs but N is 4" in error for error in failed["errors"])
    assert "matrix has 4 jobs" in run(with_value("--job-total", "4")).stderr
    assert run(with_value("--suite", "locked-suite")).returncode == 1
    no_identity = [a for a in base if a not in ("--anchor-identity", str(identity))]
    assert "anchor carries no environment identity" in run(no_identity).stderr
    (reports / "r2.json").unlink()
    bad = run(base)
    assert bad.returncode == 1
    assert "expected 3 shard reports" in bad.stderr


# -- environment identity helper ------------------------------------------------------------

_spec_id = importlib.util.spec_from_file_location(
    "env_identity", ROOT / "scripts" / "env_identity.py"
)
assert _spec_id and _spec_id.loader
ident = importlib.util.module_from_spec(_spec_id)
sys.modules.setdefault(_spec_id.name, ident)
_spec_id.loader.exec_module(ident)

LOCK = """\
# header
Alpha_Pkg==1.0 \\
    --hash=sha256:aa
    # via beta
beta[extra, more]==2.1 \\
    --hash=sha256:bb
only-linux==3.0 ; sys_platform == 'nonexistent' \\
    --hash=sha256:cc
"""
INSTALLED = {"alpha-pkg": "1.0", "beta": "2.1", "unifi-fabric-mcp-server": "0.7.1", "pip": "26.0"}
PROJECT = "unifi-fabric-mcp-server"


def test_lock_parsing_normalises_names_and_splits_conditional_pins():
    required, conditional = ident.parse_lock(LOCK)
    assert required == {"alpha-pkg": "1.0", "beta": "2.1"}
    assert conditional == {"only-linux": "3.0"}


def test_identity_matches_the_lock_pins_plus_the_project():
    assert ident.check_lock(INSTALLED, LOCK, PROJECT) == []


def test_identity_mismatch_is_listed():
    changed = {**INSTALLED, "beta": "2.2", "stray": "1"}
    errors = ident.check_lock(changed, LOCK, PROJECT)
    assert "beta is 2.2, the lock pins 2.1" in errors
    assert "stray==1 is installed but not in the lock" in errors
    wrong_conditional = {**INSTALLED, "only-linux": "9"}
    assert any("only-linux is 9" in e for e in ident.check_lock(wrong_conditional, LOCK, PROJECT))


def test_identity_missing_pin_or_project_is_listed():
    gone = {k: v for k, v in INSTALLED.items() if k != "beta"}
    assert "locked beta==2.1 is not installed" in ident.check_lock(gone, LOCK, PROJECT)
    no_project = {k: v for k, v in INSTALLED.items() if k != PROJECT}
    assert f"the project {PROJECT} is not installed" in ident.check_lock(no_project, LOCK, PROJECT)
    assert "the lock file has no pins" in ident.check_lock(INSTALLED, "# nothing\n", PROJECT)


def test_identity_is_python_plus_a_hash_of_the_sorted_distributions():
    one = ident.identity(INSTALLED)
    reordered = ident.identity(dict(reversed(INSTALLED.items())))
    assert one == reordered and one["count"] == 4
    expected = hashlib.sha256(
        "\n".join(f"{n}=={v}" for n, v in sorted(INSTALLED.items())).encode()
    ).hexdigest()
    assert one["dist_sha256"] == expected
    assert ident.identity({**INSTALLED, "beta": "2.2"})["dist_sha256"] != one["dist_sha256"]


def test_record_reads_this_environment_and_reports_an_unreadable_lock(tmp_path):
    here = ident.record(ROOT / "requirements.lock")
    assert here["identity"]["python"] and len(here["identity"]["dist_sha256"]) == 64
    assert isinstance(here["lock_errors"], list)
    missing = ident.record(tmp_path / "nope.lock")
    assert missing["identity"] == here["identity"] and "cannot read" in missing["lock_errors"][0]


def test_record_cli_writes_json_and_exits_one_on_a_difference(tmp_path):
    lock = tmp_path / "x.lock"
    lock.write_text("zzz-not-installed==1.0 \\\n    --hash=sha256:aa\n")
    out = tmp_path / "id.json"
    result = subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(ROOT / "scripts" / "env_identity.py"),
            "record",
            "--lock",
            str(lock),
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1 and "zzz-not-installed==1.0 is not installed" in result.stderr
    assert json.loads(out.read_text())["lock_errors"]


# -- coverage data checks ---------------------------------------------------------------------


def coverage_file(path, rows):
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE line_bits (file_id integer, context_id integer, numbits blob)")
        db.execute(
            "CREATE TABLE arc (file_id integer, context_id integer, fromno integer, tono integer)"
        )
        for _ in range(rows):
            db.execute("INSERT INTO line_bits VALUES (1, 1, x'01')")
    return path


def test_coverage_data_must_hold_measured_lines(tmp_path):
    assert part.coverage_has_data(coverage_file(tmp_path / "full", 1))
    assert not part.coverage_has_data(coverage_file(tmp_path / "empty", 0))
    (tmp_path / "junk").write_text("not sqlite")
    assert not part.coverage_has_data(tmp_path / "junk")
    assert not part.coverage_has_data(tmp_path / "absent")


def test_coverage_summary_keeps_percent_statements_and_missed():
    report = {
        "totals": {
            "percent_covered": 97.5,
            "num_statements": 400,
            "missing_lines": 10,
            "covered_lines": 390,
            "num_branches": 20,
        }
    }
    assert part.coverage_summary(report) == {
        "percent": 97.5,
        "statements": 400,
        "missed": 10,
        "covered": 390,
        "num_branches": 20,
    }


# -- the aggregate's artifact choice (select-artifacts) and the CI helper (shard_ci.sh) ----

SHARD_CI = ROOT / "scripts" / "shard_ci.sh"
BASH = shutil.which("bash") or "/bin/bash"


def _artifacts(*names):
    return part.select_artifacts(names, prefix="test-shard", run=RUN, n=3)


def test_select_artifacts_keeps_the_newest_attempt_of_each_shard():
    chosen, stale, errors = _artifacts(
        "test-shard-1-7-1", "test-shard-2-7-1", "test-shard-2-7-2", "test-shard-3-7-1"
    )
    assert errors == []
    assert chosen == {1: "test-shard-1-7-1", 2: "test-shard-2-7-2", 3: "test-shard-3-7-1"}
    assert stale == ["test-shard-2-7-1"]


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        (("test-shard-1-7-1", "test-shard-2-7-1"), "shard 3/3 has no artifact"),
        (("test-shard-1-7-1", "test-shard-2-7-1", "test-shard-3-8-1"), "from run 8, not 7"),
        (
            ("test-shard-1-7-1", "test-shard-2-7-1", "test-shard-3-7-1", "test-shard-4-7-1"),
            "outside 1..3",
        ),
        (
            (
                "test-shard-1-7-1",
                "test-shard-2-7-1",
                "test-shard-3-7-1",
                "scrub-oracle-shard-1-7-1",
            ),
            "unexpected artifact",
        ),
        (
            ("test-shard-1-7-1", "test-shard-2-7-1", "test-shard-3-7-1", "test-shard-x-7-1"),
            "unexpected artifact",
        ),
    ],
)
def test_select_artifacts_fails_closed(names, expected):
    _, _, errors = _artifacts(*names)
    assert any(expected in error for error in errors), errors


def _cli(*args, env=None):
    return subprocess.run(  # noqa: S603 - repository script, test-built arguments
        [sys.executable, str(ROOT / "scripts" / "shard_partition.py"), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def test_select_artifacts_cli_copies_one_directory_per_shard(tmp_path):
    root = tmp_path / "shards"
    for name in ("test-shard-1-7-1", "test-shard-2-7-1", "test-shard-2-7-2"):
        (root / name).mkdir(parents=True)
        (root / name / "report.json").write_text(json.dumps({"name": name}))
        (root / name / ".coverage").write_text("")
    out = tmp_path / "selected"
    args = ["select-artifacts", "--root", str(root), "--prefix", "test-shard"]
    result = _cli(*args, "--run-id", RUN, "--shards", "2", "--out", str(out))
    assert result.returncode == 0, result.stderr
    assert sorted(p.name for p in out.iterdir()) == ["1", "2"]
    assert json.loads((out / "2" / "report.json").read_text())["name"] == "test-shard-2-7-2"
    assert "test-shard-2-7-1 replaced by a newer attempt" in result.stdout
    # A chosen artifact without its coverage data fails, and nothing is copied.
    (root / "test-shard-2-7-2" / ".coverage").unlink()
    again = _cli(*args, "--run-id", RUN, "--shards", "2", "--out", str(tmp_path / "again"))
    assert again.returncode == 1
    assert "test-shard-2-7-2 has no .coverage" in again.stderr
    assert not (tmp_path / "again").exists()


def _shard_ci(*args, env=None):
    base = {
        k: v
        for k, v in os.environ.items()
        if k != "PYTEST_ADDOPTS"
        and not k.endswith("_COLLECT_DIR")
        and not k.startswith(("COVERAGE_", "COV_CORE_"))
    }
    return subprocess.run(  # noqa: S603 - repository script, test-built arguments
        [BASH, str(SHARD_CI), *args],
        capture_output=True,
        text=True,
        check=False,
        env={**base, **(env or {})},
    )


def test_shard_ci_plan_prints_the_matrix_and_refuses_a_bad_count():
    result = _shard_ci("plan", "4")
    assert result.returncode == 0
    assert result.stdout.splitlines() == ["shards=4", "list=[1,2,3,4]"]
    assert _shard_ci("plan", "20").stdout.splitlines()[1] == f"list={list(range(1, 21))}".replace(
        " ", ""
    )
    for bad in ("0", "257", "four", "", "-1"):
        assert _shard_ci("plan", bad).returncode == 2, bad


def test_shard_ci_check_requires_the_matrix_to_match_the_count(tmp_path):
    env = {"RUNNER_TEMP": str(tmp_path)}
    assert _shard_ci("check", "3", "4", "4", env=env).returncode == 0
    assert (tmp_path / "shard-out").is_dir()
    wrong_total = _shard_ci("check", "3", "4", "5", env=env)
    assert wrong_total.returncode == 1 and "the matrix has 5 jobs" in wrong_total.stderr
    assert _shard_ci("check", "5", "4", "4", env=env).returncode == 1
    assert _shard_ci("check", "0", "4", "4", env=env).returncode == 1


def test_shard_ci_aggregate_refuses_a_count_other_than_the_planned_one(tmp_path):
    env = {
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_RUN_ID": RUN,
        "GITHUB_SHA": COMMIT,
        "SHARD_NEEDS": "{}",
        "SHARD_REQUIRE": "classify,x-prep,x-shard",
    }
    result = _shard_ci("aggregate", "test", "python", "20", "8", env=env)
    assert result.returncode == 1
    assert "planned '8' shards, but the count is 20" in result.stderr
    assert _shard_ci("aggregate", "other", "python", "4", "4", env=env).returncode == 2
    assert _shard_ci("aggregate", "test", "python", "4", "4", "--fast", env=env).returncode == 2


def test_shard_ci_aggregate_refuses_a_missing_prep_anchor(tmp_path):
    env = {
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_RUN_ID": RUN,
        "GITHUB_SHA": COMMIT,
        "SHARD_NEEDS": "{}",
        "SHARD_REQUIRE": "classify,x-prep,x-shard",
    }
    result = _shard_ci("aggregate", "test", "python", "4", "4", env=env)
    assert result.returncode == 1
    assert "no anchor list from test-prep" in result.stderr
    (tmp_path / "anchor").mkdir()
    (tmp_path / "anchor" / "anchor.txt").write_text("tests/test_a.py::test_a\n")
    # The locked suite is gone (install-proof replaced it): its aggregate and --locked are
    # refused as usage errors, not silently accepted.
    assert _shard_ci("aggregate", "test-locked", "python", "4", "4", env=env).returncode == 2
    assert _shard_ci("aggregate", "test", "python", "4", "4", "--locked", env=env).returncode == 2


def test_summary_markdown_lists_every_shard():
    record = {
        "suite": "locked-suite",
        "n": 2,
        "anchor_count": 3,
        "anchor_sha256": "f" * 64,
        "totals": {"passed": 2, "skipped": 1, "total": 3},
        "shards": [
            {"k": 1, "attempt": "1", "selected": 2, "totals": {"passed": 2}, "install_seconds": 31},
            {"k": 2, "attempt": "2", "selected": 1, "totals": {"skipped": 1}},
        ],
    }
    text = part.summary_markdown(record, {"percent": 97.5, "statements": 10, "missed": 1})
    assert "### Shard proof: locked-suite (2 shards)" in text
    assert "Combined coverage 97.5000% of 10 statements, 1 missed." in text
    assert "| 1 | 1 | 2 | 2 | 0 | 31 |" in text and "| 2 | 2 | 1 | 0 | 1 | - |" in text


# -- scrub oracle: chunk evidence, the floor's junit, scrub-aggregate --------------------

SCRUB_CHUNK = "tests/test_secret_scrub_oracle.py::test_slow[{}]"
SCRUB_FLOOR = "tests/test_secret_scrub_oracle.py::test_slow_coverage_floor"


def scrub_shards(per_shard=((0, 1), (2, 3))):
    """K -> (report, evidence files) for shards that each ran ``per_shard[K-1]`` chunks."""
    shards = {}
    for k, chunks in enumerate(per_shard, start=1):
        outcomes = {SCRUB_CHUNK.format(c): "passed" for c in chunks}
        files = {f"slow-{72000 + c}.json": {"corpus": "slow", "seed": 72000 + c} for c in chunks}
        shards[k] = ({"outcomes": outcomes}, files)
    return shards


def test_scrub_evidence_one_file_per_chunk_passes():
    shards = scrub_shards()
    # The floor test is collected in one shard too, where it skips; it is not a chunk.
    shards[2][0]["outcomes"][SCRUB_FLOOR] = "skipped"
    assert part.scrub_evidence(shards) == []


def _drop(shards, k, name):
    del shards[k][1][name]


def _add(shards, k, name, data):
    shards[k][1][name] = data


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (lambda s: _drop(s, 2, "slow-72003.json"), "shard 2 ran 2 chunks but left 1 evidence"),
        (
            lambda s: _add(s, 1, "slow-72099.json", {"corpus": "slow", "seed": 72099}),
            "shard 1 ran 2 chunks but left 3 evidence",
        ),
        (
            lambda s: _add(s, 2, "slow-72000.json", {"corpus": "slow", "seed": 72000}),
            "seed 72000 has evidence from shards 1 and 2",
        ),
        (
            lambda s: s[1][1]["slow-72000.json"].update(seed=72001),
            "slow-72000.json does not hold the slow corpus seed 72000",
        ),
        (
            lambda s: s[1][1]["slow-72001.json"].update(corpus="fast"),
            "slow-72001.json does not hold the slow corpus seed 72001",
        ),
        (lambda s: _add(s, 1, "notes.json", {}), "unexpected evidence file 'notes.json'"),
        (
            lambda s: s[2][0]["outcomes"].update({SCRUB_CHUNK.format(3): "failed"}),
            "shard 2: chunks that did not pass: 1",
        ),
    ],
    ids=["missing", "extra", "duplicate", "wrong-seed", "wrong-corpus", "stray", "failed"],
)
def test_scrub_evidence_fails_closed(mutate, expected):
    shards = scrub_shards()
    mutate(shards)
    errors = part.scrub_evidence(shards)
    assert any(expected in error for error in errors), errors


JUNIT = """<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest">
<testcase classname="tests.test_secret_scrub_oracle" name="test_slow_coverage_floor" time="0.5"
>{body}</testcase></testsuite></testsuites>"""


@pytest.mark.parametrize(
    ("body", "passed"),
    [
        ("", True),
        ('<skipped message="aggregate step"/>', False),
        ('<failure message="below the floor"/>', False),
        ('<error message="setup"/>', False),
    ],
    ids=["passed", "skipped", "failed", "error"],
)
def test_junit_passed_counts_only_a_case_that_ran_and_passed(tmp_path, body, passed):
    name = "tests.test_secret_scrub_oracle::test_slow_coverage_floor"
    assert part.junit_passed(JUNIT.format(body=body)) == (([name], []) if passed else ([], [name]))
    report = tmp_path / "floor.xml"
    report.write_text(JUNIT.format(body=body))
    result = _cli("junit-passed", str(report), "--count", "1")
    assert result.returncode == (0 if passed else 1), result.stderr
    assert _cli("junit-passed", str(report), "--count", "2").returncode == 1


def _scrub_selected(tmp_path, shards):
    selected = tmp_path / "selected"
    for k, (report, files) in shards.items():
        (selected / str(k) / "evidence").mkdir(parents=True)
        (selected / str(k) / "report.json").write_text(json.dumps(report))
        for name, data in files.items():
            (selected / str(k) / "evidence" / name).write_text(json.dumps(data))
    return selected


def test_scrub_evidence_cli_merges_one_file_per_chunk(tmp_path):
    selected = _scrub_selected(tmp_path, scrub_shards())
    out = tmp_path / "merged"
    result = _cli(
        "scrub-evidence", "--shards-dir", str(selected), "--shards", "2", "--out", str(out)
    )
    assert result.returncode == 0, result.stderr
    assert sorted(p.name for p in out.iterdir()) == [f"slow-{72000 + c}.json" for c in range(4)]
    assert "4 chunk files from 2 shards, one per chunk" in result.stdout


def test_scrub_evidence_cli_fails_closed_and_merges_nothing(tmp_path):
    shards = scrub_shards()
    _drop(shards, 1, "slow-72001.json")
    selected = _scrub_selected(tmp_path, shards)
    (selected / "3").mkdir()
    out = tmp_path / "merged"
    result = _cli(
        "scrub-evidence", "--shards-dir", str(selected), "--shards", "2", "--out", str(out)
    )
    assert result.returncode == 1
    assert "unexpected shard directories ['3']" in result.stderr
    assert "shard 1 ran 2 chunks but left 1 evidence files" in result.stderr
    assert not out.exists()
    missing = _cli(
        "scrub-evidence", "--shards-dir", str(selected), "--shards", "4", "--out", str(out)
    )
    assert missing.returncode == 1 and "shard 4 has no report" in missing.stderr


def test_select_artifacts_cli_requires_the_named_files(tmp_path):
    root = tmp_path / "shards"
    for k in (1, 2):
        (root / f"scrub-oracle-shard-{k}-7-1").mkdir(parents=True)
        (root / f"scrub-oracle-shard-{k}-7-1" / "report.json").write_text("{}")
    args = ["select-artifacts", "--root", str(root), "--prefix", "scrub-oracle-shard"]
    args += ["--run-id", RUN, "--shards", "2"]
    # The default also requires coverage data, which the scrub shards do not produce.
    assert _cli(*args, "--out", str(tmp_path / "a")).returncode == 1
    result = _cli(*args, "--out", str(tmp_path / "b"), "--files", "report.json")
    assert result.returncode == 0, result.stderr
    assert sorted(p.name for p in (tmp_path / "b").iterdir()) == ["1", "2"]


def test_shard_ci_scrub_aggregate_refuses_a_count_other_than_the_planned_one(tmp_path):
    env = {
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_RUN_ID": RUN,
        "GITHUB_SHA": COMMIT,
        "SHARD_NEEDS": "{}",
        "SHARD_REQUIRE": "classify,x-prep,x-shard",
    }
    result = _shard_ci("scrub-aggregate", "python", "25", "20", env=env)
    assert result.returncode == 1
    assert "scrub-oracle-prep planned '20' shards, but the count is 25" in result.stderr
    assert _shard_ci("scrub-aggregate", "python", "0", "0", env=env).returncode == 1
    assert _shard_ci("scrub-aggregate", "python", "25", env=env).returncode == 2


def test_shard_ci_scrub_aggregate_fails_closed_on_a_missing_shard(tmp_path):
    """Real anchor collection; one shard's artifact is absent, so selection fails before
    any evidence or floor step runs."""
    shards = tmp_path / "shards"
    (shards / "scrub-oracle-shard-1-7-1").mkdir(parents=True)
    (shards / "scrub-oracle-shard-1-7-1" / "report.json").write_text("{}")
    env = {
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_RUN_ID": RUN,
        "GITHUB_SHA": COMMIT,
        "SHARD_NEEDS": "{}",
        "SHARD_REQUIRE": "classify,x-prep,x-shard",
        "GITHUB_STEP_SUMMARY": "",
    }
    result = _shard_ci("scrub-aggregate", sys.executable, "2", "2", env=env)
    assert result.returncode == 1
    assert "shard 2/2 has no artifact" in result.stderr
    anchor = part.parse_collect_only((tmp_path / "proof" / "anchor.txt").read_text())
    child = [i for i in anchor if i.startswith("tests/test_secret_scrub_child_breaks_split.py::")]
    assert len(child) >= 24, child  # the split differential's slow cases are in the anchor too
    rest = [i for i in anchor if i not in child]
    assert sorted(rest) == sorted([SCRUB_CHUNK.format(c) for c in range(200)] + [SCRUB_FLOOR])
    assert not (tmp_path / "scrub-evidence").exists()
    assert not (tmp_path / "proof" / "floor.xml").exists()


DEAD_ITEM_PROBE = """
import gc, json, os
import pytest
from _pytest.python import Function

@pytest.hookimpl(trylast=True)
def pytest_collection_finish(session):
    gc.collect()
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    with open(os.environ["ITEMS_OUT"], "w") as fh:
        json.dump(
            {
                "kept": len(session.items),
                "alive": sum(1 for obj in gc.get_objects() if isinstance(obj, Function)),
                "deselected": len(reporter.stats.get("deselected", [])),
            },
            fh,
        )
"""


def test_a_shard_does_not_keep_the_other_shards_items_alive(suite, monkeypatch):
    """The terminal reporter holds every deselected item for its summary count; each worker
    then held the whole suite's items (about 7 KiB each) to run one shard of it."""
    plain = len(collected(suite))
    (suite / "conftest.py").write_text(DEAD_ITEM_PROBE)
    out = suite / "items.json"
    monkeypatch.setenv("ITEMS_OUT", str(out))
    result = run_pytest(suite, "--shard", "1/3", "--collect-only", "-q")
    counts = json.loads(out.read_text())
    assert counts["kept"] < plain
    assert counts["alive"] == counts["kept"], counts
    # the summary line still counts them (the other shards' items and the one -m deselected)
    assert counts["deselected"] == plain - counts["kept"] + 1, counts
    assert f"{counts['deselected']} deselected" in result.stdout, result.stdout


COLLECT_PROBE = """
import gc, json, os
import pytest
from _pytest.python import Function

_alive = []

def _count():
    gc.collect()
    return sum(1 for obj in gc.get_objects() if isinstance(obj, Function))

def pytest_collectstart(collector):
    if collector.nodeid.endswith("test_gamma.py"):  # the last module, before it is collected
        _alive.append(_count())

@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(session, items):
    with open(os.environ["ITEMS_OUT"], "w") as fh:
        json.dump({"kept": len(items), "before_last_module": _alive[0], "after": _count()}, fh)
"""


def test_a_shard_drops_the_other_shards_items_as_each_module_is_collected(suite, monkeypatch):
    """Items of other shards were all built and held until collection ended (about 7 KiB
    each, the whole suite in every worker); now a module's items of other shards are gone
    before the next module is collected."""
    plain = len(collected(suite))
    (suite / "conftest.py").write_text(COLLECT_PROBE)
    out = suite / "items.json"
    monkeypatch.setenv("ITEMS_OUT", str(out))
    run_pytest(suite, "--shard", "1/3", "--collect-only", "-q")
    early = json.loads(out.read_text())
    assert 0 < early["kept"] < plain
    assert early["after"] == early["kept"], early
    run_pytest(suite, "--shard", "1/3", "--shard-prune-late", "--collect-only", "-q")
    late = json.loads(out.read_text())  # the control: everything is held until the end
    assert late["kept"] >= plain, late  # the shard is cut after this point
    assert late["after"] >= plain, late
    assert early["before_last_module"] < late["before_last_module"], (early, late)


def _shard_reports(suite, tag, *args, workers=()):
    reports = []
    for k in (1, 2, 3):
        path = suite / f"{tag}{k}.json"
        run_pytest(suite, "-q", *workers, *args, *shard_args(k, 3, path))
        reports.append(json.loads(path.read_text()))
    return reports


@pytest.mark.parametrize(
    "extra",
    [[], ["-k", "test_b or test_c or alpha or grouped"], ["-m", "slow or not tls"]],
    ids=["default", "keyword", "marker"],
)
@pytest.mark.parametrize(
    "workers",
    [[], ["-n", "2", "--dist", "loadgroup", "--max-worker-restart=0"]],
    ids=["serial", "n2"],
)
def test_pruning_while_collecting_selects_what_pruning_afterwards_selects(suite, workers, extra):
    """Same shard, same proof: the report fields the verifier reads and the deselected count."""
    early = _shard_reports(suite, "early", *extra, workers=workers)
    late = _shard_reports(suite, "late", "--shard-prune-late", *extra, workers=workers)
    for mine, theirs in zip(early, late, strict=True):
        for field in ("full_sha256", "full_count", "selected", "groups", "outcomes"):
            assert mine[field] == theirs[field], field
    assert (
        part.verify(
            collected(suite, *extra), early, coverage_files=["a", "b", "c"], **verify_args()
        )
        == []
    )


def test_the_deselected_and_collected_counts_are_the_same_early_and_late(suite):
    def summary(*args):
        lines = run_pytest(suite, "-q", *args, "--shard", "2/3").stdout.strip().splitlines()
        return lines[-1].split(" in ")[0]

    def collect_summary(*args):
        out = run_pytest(suite, "--collect-only", "-q", "--shard", "2/3", *args).stdout
        return out.strip().splitlines()[-1].split(" in ")[0]

    early = summary()
    assert early == summary("--shard-prune-late")
    assert "deselected" in early
    counts = collect_summary()
    assert counts == collect_summary("--shard-prune-late")
    # selected/collected (N deselected): the collected count is every item, as without --shard
    # (the suite's 19 tests and the one the -m expression removes)
    assert f"/{len(collected(suite)) + 1} tests collected" in counts, counts


def test_a_run_that_reshapes_the_item_list_falls_back_to_pruning_afterwards(suite):
    """--deselect (and --lf, --ff, --sw) also cut the list; they are applied before the shard."""
    victim = "test_gamma.py::test_c1"
    plain = collected(suite, "--shard", "1/1")
    cut = collected(suite, "--shard", "1/1", "--deselect", victim)
    assert [i for i in plain if i not in cut] == [victim]


MODE_PROBE = """
import json, os

def pytest_collection_finish(session):
    shard = session.config.pluginmanager.get_plugin("unifi-shard")
    with open(os.environ["MODE_OUT"], "w") as fh:
        json.dump({"early": shard._early}, fh)
"""


@pytest.mark.parametrize(
    ("args", "early"),
    [
        ([], True),
        (["-m", "slow or not tls"], True),
        (["-m", "not slow and (not mutating or integration)"], True),
        # -m naming a marker a plugin adds (hypothesis adds it in its own modifyitems)
        (["-m", "hypothesis"], False),
        (["-m", "slow or hypothesis"], False),
        (["-m", "not xdist_group"], False),
        (["-k", "test_b"], False),
        # a node id: pytest narrows to it only after the module has been reported
        (["test_gamma.py::test_c1"], False),
        (["--deselect", "test_gamma.py::test_c1"], False),
        (["--lf"], False),
        (["--ff"], False),
        (["--sw"], False),
        # stepwise turns itself on for these in its own pytest_configure, after the shard
        # plugin was built
        (["--sw-skip"], False),
        (["--sw-reset"], False),
        (["--shard-prune-late"], False),
    ],
    ids=lambda value: " ".join(value) if isinstance(value, list) else str(value),
)
def test_which_invocations_cut_the_shard_while_collecting(suite, monkeypatch, args, early):
    (suite / "conftest.py").write_text(MODE_PROBE)
    out = suite / "mode.json"
    monkeypatch.setenv("MODE_OUT", str(out))
    # (an empty shard exits 5, which is not what this test is about)
    run_pytest(suite, "--shard", "1/3", "--collect-only", "-q", *args, cache=True, check=False)
    assert json.loads(out.read_text()) == {"early": early}


def test_a_node_id_argument_leaves_the_proof_list_as_long_as_the_run(suite):
    """pytest reports the whole module before it narrows to ``file::name``: the full list a
    shard records must still be the one a plain collection of the same arguments gives."""
    target = "test_gamma.py::test_c1"
    counts = {}
    for mode in ([], ["--shard-prune-late"]):
        path = suite / f"node{len(mode)}.json"
        run_pytest(suite, "--collect-only", "-q", target, *mode, *shard_args(1, 1, path))
        report = json.loads(path.read_text())
        counts[len(mode)] = (report["full_count"], report["selected"])
    assert counts[0] == counts[1] == (1, [target])


PLUGIN_MARK_SUITE = """
from hypothesis import given, strategies as st

{tests}

def test_plain():
    pass
"""


def test_a_marker_a_plugin_adds_is_seen_by_the_shard(tmp_path):
    """hypothesis adds its ``hypothesis`` marker in its own modifyitems, after the early cut:
    ``-m hypothesis`` must select the same tests in every shard either way."""
    tests = "\n".join(
        f"@given(st.integers())\ndef test_prop_{i}(x):\n    pass\n" for i in range(12)
    )
    (tmp_path / "test_prop.py").write_text(PLUGIN_MARK_SUITE.format(tests=tests))
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    anchor = collected(tmp_path, "-m", "hypothesis")
    assert len(anchor) == 12
    early, late = [], []
    for k in (1, 2, 3):
        for mode, out in (([], early), (["--shard-prune-late"], late)):
            path = tmp_path / f"r{len(mode)}{k}.json"
            run_pytest(
                tmp_path, "--collect-only", "-q", "-m", "hypothesis", *mode, *shard_args(k, 3, path)
            )
            out.append(json.loads(path.read_text()))
    assert sorted(i for r in early for i in r["selected"]) == sorted(anchor)
    for mine, theirs in zip(early, late, strict=True):
        for field in ("full_sha256", "full_count", "selected", "groups"):
            assert mine[field] == theirs[field], field
    assert {r["full_sha256"] for r in early} == {part.ids_digest(anchor)}  # the plain list


def test_the_static_markers_are_the_repos_decorator_markers():
    declared = {
        line.split(":", 1)[0].strip().strip('"')
        for line in (ROOT / "pyproject.toml")
        .read_text()
        .split("markers = [", 1)[1]
        .split("]\n")[0]
        .splitlines()
        if ":" in line
    }
    assert _sharding.STATIC_MARKERS <= declared, declared


HEAVY_CONFTEST = """
import json, os
from pathlib import Path

import pytest

from tests import _sharding

_sharding.HEAVY_UNITS = Path(os.environ["HEAVY_LIST"])


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    # after the early cut, before the shard plugin's own (last) hook
    with open(os.environ["BEFORE_LATE"] + os.environ["SHARD_K"], "w") as fh:
        json.dump([_sharding.canonical_id(item) for item in items], fh)
"""


def test_heavy_units_are_held_until_the_late_hook_places_them(suite, monkeypatch):
    """A heavy unit's shard depends on which heavy units exist, so its items are never cut
    early: every shard holds them until the late hook, and the result is the late path's."""
    heavy = {"alpha-group": 100, "test_gamma.py::test_c2": 50}
    (suite / "heavy.json").write_text(json.dumps({"format": 1, "note": "t", "units": heavy}))
    (suite / "conftest.py").write_text(HEAVY_CONFTEST)
    monkeypatch.setenv("HEAVY_LIST", str(suite / "heavy.json"))
    monkeypatch.setenv("BEFORE_LATE", str(suite / "before-late."))
    monkeypatch.setenv("SHARD_K", "0")
    held_ids = {i for i in collected(suite) if "test_alpha.py" in i or i.endswith("test_c2")}
    assert len(held_ids) == 6
    early, late = [], []
    for k in (1, 2, 3):
        monkeypatch.setenv("SHARD_K", str(k))
        for mode, out in (([], early), (["--shard-prune-late"], late)):
            path = suite / f"h{len(mode)}{k}.json"
            run_pytest(suite, "--collect-only", "-q", *mode, *shard_args(k, 3, path))
            out.append(json.loads(path.read_text()))
            if not mode:
                before = set(json.loads((suite / f"before-late.{k}").read_text()))
                assert held_ids <= before, (k, sorted(held_ids - before))
                light = before - held_ids
                # (the one light xdist_group is "beta-group"; every other light unit is its id)
                units = {"beta-group" if i.endswith("test_grouped") else i for i in light}
                assert all(part.hash_shard(unit, 3) == k for unit in units), (k, sorted(units))
    for mine, theirs in zip(early, late, strict=True):
        for field in ("full_sha256", "full_count", "selected", "groups"):
            assert mine[field] == theirs[field], field
    placed = {i: r["k"] for r in early for i in r["selected"]}
    assert len({placed[i] for i in held_ids if "test_alpha.py" in i}) == 1  # a group stays whole
    assert {r["full_sha256"] for r in early} == {part.ids_digest(collected(suite))}


# ---------------------------------------------------------------------------
# The scrub aggregate must prove passed slow cases, and diagnostics hide env digests.


@pytest.mark.parametrize("outcome,expected", [("passed", 0), ("skipped", 1), ("xfailed", 1)])
def test_split_floor_counts_passed(tmp_path, outcome, expected):
    text = (ROOT / "scripts/shard_ci.sh").read_text()
    assert "# BEGIN split passed proof" in text
    code = text.split("# BEGIN split passed proof\n", 1)[1].split("# END split passed proof", 1)[0]
    folder = tmp_path / "1"
    folder.mkdir()
    outcomes = {
        f"tests/test_secret_scrub_child_breaks_split.py::test_case[{i}]": outcome for i in range(24)
    }
    (folder / "report.json").write_text(json.dumps({"outcomes": outcomes}))
    run = subprocess.run(  # noqa: S603 - fixed repository test command
        [sys.executable, "-c", code, str(tmp_path), "24"], capture_output=True, text=True
    )
    assert run.returncode == expected, run.stderr


def test_no_env_value_digest_diagnostic():
    text = (ROOT / "scripts/shard_ci.sh").read_text()
    assert "digest(v)" not in text


def test_file_level_shard_anchor_slices_files_and_verifies_disjoint_coverage(suite):
    anchor = collected(suite)
    anchor_file = suite / "anchor.txt"
    anchor_file.write_text("\n".join(anchor) + "\n", encoding="utf-8")
    placed = part.assign_files(anchor, {"test_alpha.py::test_a[0]": 100.0}, 3)
    assert set(placed) == {"test_alpha.py", "test_beta.py", "test_gamma.py"}
    assert placed["test_alpha.py"] == 1
    reports = []
    for k in (1, 2, 3):
        files = sorted(f for f, sk in placed.items() if sk == k)
        assert files
        report_path = suite / f"file-shard-{k}.json"
        run_pytest(
            suite,
            *files,
            "-q",
            *shard_args(k, 3, report_path),
            "--shard-anchor",
            str(anchor_file),
        )
        reports.append(json.loads(report_path.read_text(encoding="utf-8")))
    assert {r["full_sha256"] for r in reports} == {part.ids_digest(anchor)}
    assert sorted(i for r in reports for i in r["selected"]) == sorted(anchor)
    errors = part.verify(anchor, reports, n=3, suite="test", run=str(reports[0]["run"]))
    assert errors == []


def test_export_suite_namespaces_xdist_group_marks_per_target_module():
    import types

    from tests import _discovery_properties_support as dps

    @pytest.mark.xdist_group(name="large-bodies")
    def test_sample():
        pass

    src_mod = types.ModuleType("tests._isolated_sample")
    src_mod.test_sample = test_sample  # type: ignore[attr-defined]
    target_globals: dict[str, object] = {"__name__": "tests.test_discovery_properties"}
    exported_map: dict[str, set[str]] = {}
    dps.export_suite(target_globals, exported_map, src_mod)
    exported = target_globals["test_sample"]
    marks = [m for m in getattr(exported, "pytestmark", []) if m.name == "xdist_group"]
    assert len(marks) == 1
    assert marks[0].kwargs.get("name") == "test_discovery_properties:large-bodies"


def test_assign_files_ignores_weights_for_excluded_anchor_units():
    """Topic 9b: excluded heavy units (e.g. test_slow) must not inflate a file's shard weight."""
    anchor = [
        "tests/test_secret_scrub_oracle.py::test_fast_one",
        *[f"tests/test_other_{i}.py::test_case_{j}" for i in range(4) for j in range(10)],
    ]
    excluded_weights = {
        f"tests/test_secret_scrub_oracle.py::test_slow[{i}]": 132.5 for i in range(200)
    }
    placed = part.assign_files(anchor, excluded_weights, 2)
    # Without the 26,500s of excluded weights, test_secret_scrub_oracle.py weighs 1 (not 26,501),
    # so it shares a shard with other files instead of being stranded alone on shard 1.
    shard_of_oracle = placed["tests/test_secret_scrub_oracle.py"]
    peers = [f for f, s in placed.items() if s == shard_of_oracle]
    assert len(peers) > 1, placed
