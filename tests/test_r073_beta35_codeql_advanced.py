"""Executable contract for the sanitizer-aware public CodeQL scan."""

import re
from pathlib import Path

import yaml

IGNORE_KEY = "paths-" + "ignore"
ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / ".github/codeql/sanitizers"


def test_advanced_workflow_shape():
    path = ROOT / ".github/workflows/codeql-advanced.yml"
    assert path.is_file(), "advanced CodeQL workflow is missing"
    text = path.read_text()
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["analyze"]
    assert job["permissions"] == {"contents": "read", "actions": "read", "security-events": "write"}
    assert job["strategy"]["matrix"]["language"] == ["python", "actions", "ruby"]
    assert "public" in job["if"]
    for step in job["steps"]:
        if "uses" in step:
            assert re.fullmatch(r"[^@]+@[a-f0-9]{40}", step["uses"])
    init = next(
        s for s in job["steps"] if s.get("uses", "").startswith("github/codeql-action/init@")
    )
    assert ".github/codeql/python.yml" in init["with"]["config-file"]
    assert "2.27.4" in text
    assert "89ed56c8ec6bfccef6a0d2e7fe86da0469ca24b4db08b88016ec134b942c17a4" in text
    assert "persist-credentials: false" in text


def test_pack_is_version_locked_and_replaces_only_three_queries():
    assert PACK.is_dir(), "custom sanitizer query pack is missing"
    pack = yaml.safe_load((PACK / "qlpack.yml").read_text())
    assert pack["dependencies"] == {"codeql/python-all": "7.2.9", "codeql/python-queries": "1.9.0"}
    suite = yaml.safe_load((PACK / "sanitizers.qls").read_text())
    excluded = next(row["exclude"]["query path"] for row in suite if "exclude" in row)
    assert set(excluded) == {
        "Security/CWE-312/CleartextLogging.ql",
        "Security/CWE-312/CleartextStorage.ql",
        "Security/CWE-327/WeakSensitiveDataHashing.ql",
    }
    for name in ("CleartextLogging", "CleartextStorage", "WeakSensitiveDataHashing"):
        query = (PACK / "queries" / f"{name}.ql").read_text()
        assert "import Sanitizers" in query
        assert "@id py/" in query
    config = yaml.safe_load((ROOT / ".github/codeql/python.yml").read_text())
    assert config["disable-default-queries"] is True
    assert config["queries"] == [{"uses": "./.github/codeql/sanitizers/sanitizers.qls"}]
    # the reviewed fixtures are the only exclusions; src/ is scanned in full.
    assert config[IGNORE_KEY] == ["tests/**", "scripts/install_smoke.py"]
    assert not [p for p in config[IGNORE_KEY] if p.startswith("src")]
    assert "query-" + "filters" not in config


def test_workflow_runner_is_the_runner_variable_or_the_public_hosted_label():
    workflow = yaml.safe_load((ROOT / ".github/workflows/codeql-advanced.yml").read_text())
    runs_on = workflow["jobs"]["analyze"]["runs-on"]
    assert runs_on == "ubuntu-latest" or re.fullmatch(
        r"\$\{\{ fromJSON\(vars\.LINUX_RUNNER \|\| '\[[^\]']*\]'\) \}\}", runs_on
    ), runs_on


def test_advanced_workflow_has_a_weekly_scan():
    workflow = yaml.safe_load((ROOT / ".github/workflows/codeql-advanced.yml").read_text())
    events = workflow.get("on", workflow.get(True))
    assert events.get("schedule") == [{"cron": "23 5 * * 1"}]
