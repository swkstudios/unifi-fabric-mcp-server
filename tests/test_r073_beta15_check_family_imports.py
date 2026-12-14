"""P15 regression checks."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ast

import check_family_imports as check


@pytest.mark.parametrize(
    "module,pkg", [("unifi_fabric.families.alpha.x", False), ("unifi_fabric.families.alpha", True)]
)
@pytest.mark.parametrize("arg", ["__package__", "package=__package__"])
def test_relative_package(module, pkg, arg, tmp_path):
    v = check._Visitor(module, pkg, tmp_path)
    v.visit(ast.parse(f"importlib.import_module('..beta.x', {arg})"))
    assert any(r[3] == "unifi_fabric.families.beta.x" for r in v.refs)
