"""The one loader for the repository's own GitHub workflow files.

Each workflow under ``.github/workflows`` is parsed once per process and every call returns a
deep copy, so a test can change what it gets without touching another test's view. Files
outside that directory (a temporary tree a test writes) are parsed fresh on every call.
"""

from __future__ import annotations

import copy
from functools import cache
from pathlib import Path
from typing import Any

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


@cache
def _parsed(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_workflow(name: str | Path) -> Any:
    """Return the parsed workflow named ``name`` (``"ci.yml"``) or at path ``name``."""
    path = Path(name)
    if len(path.parts) == 1:
        path = WORKFLOWS / path
    path = path.resolve()
    if path.parent != WORKFLOWS:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    return copy.deepcopy(_parsed(path))
