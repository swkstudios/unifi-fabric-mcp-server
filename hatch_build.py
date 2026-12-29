"""Hatchling build hook: refuse to package a tree without its runtime generated files.

The files are the ``[tool.hatch.build] artifacts`` of pyproject.toml.
"""

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class RuntimeArtifactsHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        # An editable install is how a checkout bootstraps before anything is generated.
        if version == "editable" or self.target_name not in {"wheel", "sdist"}:
            return
        root = Path(self.root)
        missing = [
            pattern
            for pattern in self.build_config.build_config["artifacts"]
            if not any(path.is_file() for path in root.glob(pattern))
        ]
        if missing:
            raise RuntimeError(
                "missing runtime generated files:\n  "
                + "\n  ".join(missing)
                + "\nRun `python3 scripts/regen_docs.py --build --runtime-only` first."
            )
