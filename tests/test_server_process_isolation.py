"""The sanctioned server-import path must preserve every package binding."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests._server_import_isolation import (
    _module_plan,
    item_needs_isolation,
    needs_isolation,
    run_isolated_test,
)


@pytest.mark.parametrize(
    "nodeid",
    [
        "tests/test_test_isolation.py::test_reload_under_bearer_env",
        "tests/test_test_isolation.py::test_server_import_namespace_is_restored[reimport]",
    ],
    ids=["reload", "reimport"],
)
def test_all_package_bindings_survive_server_import(nodeid):
    # Keep actual objects alive so id reuse cannot hide a replacement.
    before = {
        name: (module, vars(module).copy())
        for name, module in tuple(sys.modules.items())
        if name == "unifi_fabric" or name.startswith("unifi_fabric.")
    }
    reports = run_isolated_test(nodeid, Path(__file__).resolve().parents[1])
    assert all(report.passed for report in reports), reports
    after = {
        name: module
        for name, module in tuple(sys.modules.items())
        if name == "unifi_fabric" or name.startswith("unifi_fabric.")
    }
    differences = []
    for module_name in before.keys() | after.keys():
        if module_name not in before or module_name not in after:
            differences.append(module_name)
            continue
        module, namespace = before[module_name]
        if after[module_name] is not module:
            differences.append(module_name)
        current = vars(after[module_name])
        for name in namespace.keys() | current.keys():
            if name not in namespace or name not in current or current[name] is not namespace[name]:
                differences.append(f"{module_name}.{name}")
    assert not differences, "server import leaked bindings: " + ", ".join(sorted(differences))


def test_child_assertion_failure_is_preserved(tmp_path):
    """A disposable test must still fail the outer run with its real assertion."""
    child = tmp_path / "test_child_failure.py"
    child.write_text(
        'def test_original_assertion():\n    assert False, "original child assertion"\n',
        encoding="utf-8",
    )
    reports = run_isolated_test(str(child), Path(__file__).resolve().parents[1])
    assert [report.when for report in reports] == ["setup", "call", "teardown"]
    assert reports[0].passed and reports[2].passed
    assert reports[1].failed
    assert "original child assertion" in str(reports[1].longrepr)


def test_isolated_item_tears_down_the_one_before_it(tmp_path):
    """plain item, isolated item, then an item in another package: no stale setup stack."""
    modules = {
        "a/test_1_plain.py": "def test_plain():\n    pass\n",
        "a/test_2_reload.py": "import importlib\nimport json\n\n\n"
        "def test_reload():\n    importlib.reload(json)\n",
        "b/test_3_after.py": "def test_after():\n    pass\n",
    }
    for name, source in modules.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        (path.parent / "__init__.py").touch()
        path.write_text(source, encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
    env = {
        k: v
        for k, v in os.environ.items()
        if k != "PYTEST_ADDOPTS"
        and not k.endswith("_COLLECT_DIR")
        and not k.startswith(("COVERAGE_", "COV_CORE_"))
    }
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    args = ["-n", "0", "-c", "pyproject.toml", "-p", "no:cacheprovider"]
    result = subprocess.run(  # noqa: S603 -- this interpreter on synthetic modules
        [sys.executable, "-m", "pytest", *args, "-p", "tests._server_import_isolation", *modules],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "3 passed" in result.stdout


def test_per_item_isolation_targets_only_tests_reaching_importlib_reload(tmp_path):
    """Only tests that reach importlib.reload (directly, via helper, or via fixture) isolate;
    sibling tests and unrelated .reload() object methods stay in-process."""
    mod = tmp_path / "test_mixed_reload.py"
    mod.write_text(
        """
import importlib
import pytest

def _helper_reload(mod):
    importlib.reload(mod)

@pytest.fixture
def reloaded_fix():
    import json
    importlib.reload(json)

def test_plain_sibling():
    pass

def test_direct_reload():
    import json
    importlib.reload(json)

def test_via_helper():
    import json
    _helper_reload(json)

def test_via_fixture(reloaded_fix):
    pass

def test_object_method_reload():
    class Mgr:
        def reload(self):
            return True
    assert Mgr().reload()
""",
        encoding="utf-8",
    )
    plan = _module_plan(mod)
    assert not plan.whole_module
    assert needs_isolation(mod)
    assert (None, "test_direct_reload") in plan.tainted_funcs
    assert (None, "test_via_helper") in plan.tainted_funcs
    assert (None, "test_via_fixture") in plan.tainted_funcs
    assert "reloaded_fix" in plan.tainted_fixtures
    assert (None, "test_plain_sibling") not in plan.tainted_funcs
    assert (None, "test_object_method_reload") not in plan.tainted_funcs


def test_non_importlib_reload_method_never_triggers_isolation(tmp_path):
    mod = tmp_path / "test_tls_manager.py"
    mod.write_text(
        """
def test_tls_hot_reload(manager):
    assert manager.reload() is True
""",
        encoding="utf-8",
    )
    assert not needs_isolation(mod)


def test_autouse_fixture_and_from_import_reload_fail_closed_to_module(tmp_path):
    mod = tmp_path / "test_autouse_reload.py"
    mod.write_text(
        """
from importlib import reload as rl
import json
import pytest

@pytest.fixture(autouse=True)
def _reset():
    rl(json)

def test_any():
    pass
""",
        encoding="utf-8",
    )
    plan = _module_plan(mod)
    assert plan.whole_module
    assert needs_isolation(mod)


def test_fail_closed_on_dotted_star_getattr_kwarg_and_sys_modules_pop(tmp_path):
    cases = {
        "dotted": (
            "import importlib.util\nimport json\ndef test_x():\n    importlib.reload(json)\n"
        ),
        "star": ("from importlib import *\nimport json\ndef test_x():\n    reload(json)\n"),
        "getattr": (
            "import importlib\nimport json\ndef test_x():\n    getattr(importlib, 'reload')(json)\n"
        ),
        "kwarg": (
            "import importlib\n"
            "def test_x():\n    importlib.import_module(name='unifi_fabric.server')\n"
        ),
        "pop": ("import sys\ndef test_x():\n    sys.modules.pop('unifi_fabric.server', None)\n"),
        "delitem": (
            "import operator, sys\n"
            "def test_x():\n    operator.delitem(sys.modules, 'unifi_fabric.server')\n"
        ),
    }
    for label, src in cases.items():
        mod = tmp_path / f"test_case_{label}.py"
        mod.write_text(src, encoding="utf-8")
        plan = _module_plan(mod)
        assert (None, "test_x") in plan.tainted_funcs, label


def test_fail_closed_on_inheritance_cross_class_named_fixture_and_setupclass(tmp_path):
    mod = tmp_path / "test_complex_isolation.py"
    mod.write_text(
        """
import importlib
import json
import pytest

class Helper:
    @staticmethod
    def do_reload():
        importlib.reload(json)

class Base:
    def _do_reload(self):
        importlib.reload(json)

    def test_inherited(self):
        self._do_reload()

class TestChild(Base):
    def test_calls_base(self):
        self._do_reload()

    def test_clean_sibling(self):
        pass

class TestWithSetupClass:
    @classmethod
    def setUpClass(cls):
        importlib.reload(json)

    def test_one(self):
        pass

@pytest.fixture(name="fresh_srv")
def _impl():
    importlib.reload(json)

def test_uses_helper():
    Helper.do_reload()

def test_uses_named_fixture(fresh_srv):
    pass
""",
        encoding="utf-8",
    )
    plan = _module_plan(mod)
    assert not plan.whole_module
    assert (None, "test_uses_helper") in plan.tainted_funcs
    assert "fresh_srv" in plan.tainted_fixtures
    assert ("TestChild", "test_calls_base") in plan.tainted_funcs
    assert ("Base", "test_inherited") in plan.tainted_funcs
    assert "TestWithSetupClass" in plan.tainted_classes
    assert ("TestChild", "test_clean_sibling") not in plan.tainted_funcs

    class FakeItem:
        def __init__(self, path, cls, name, fixturenames=()):
            self.path = path
            self.cls = cls
            self.name = name
            self.originalname = name
            self.fixturenames = fixturenames

    class BaseStub:
        pass

    BaseStub.__name__ = "Base"

    class ChildStub(BaseStub):
        pass

    ChildStub.__name__ = "TestChild"

    class SetupClassStub:
        pass

    SetupClassStub.__name__ = "TestWithSetupClass"

    assert item_needs_isolation(FakeItem(mod, ChildStub, "test_inherited"))
    assert item_needs_isolation(FakeItem(mod, ChildStub, "test_calls_base"))
    assert not item_needs_isolation(FakeItem(mod, ChildStub, "test_clean_sibling"))
    assert item_needs_isolation(FakeItem(mod, SetupClassStub, "test_one"))
    assert item_needs_isolation(FakeItem(mod, None, "test_uses_named_fixture", ("fresh_srv",)))
