"""Copy the repository root as git tracks it, never what happens to sit beside it.

A test that copies the whole root to mutate it (a release bump, a doc render, a workflow
transform) must not read files that merely exist in the working tree at that moment.
Under pytest -n with coverage, other workers create and delete .coverage.<host>.pid*
files in the root; shutil.copytree lists such a file, the worker removes it, and the
copy fails with FileNotFoundError. Pytest and tool caches, editor swap files and temp
files are the same hazard. copy_tracked_tree therefore copies only the paths
git ls-files reports, so an untracked file is never opened, listed or copied.

When git cannot answer for the tree (no git, no .git, a tree exported inside some
other checkout), the copy falls back to the caller's ignore patterns plus
TRANSIENT_IGNORE: the same walk as before, with the same exposure.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

Ignore = Callable[[str, list[str]], set[str]]

# What a walking copy must skip when git cannot say which files are tracked.
TRANSIENT_IGNORE: Ignore = shutil.ignore_patterns(
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "*.pyc",
    ".coverage*",
    ".*_cache",
    ".hypothesis",
    "node_modules",
)


def tracked_paths(root: Path) -> list[str] | None:
    """POSIX paths git ls-files reports under root, or None when git cannot answer.

    None when git is missing, refuses the repository, or root is not the top of its
    own work tree (a tree exported without .git inside another checkout).
    """
    git = ("git", "-C", str(root))
    try:
        top = subprocess.run(  # noqa: S603 - fixed argv, read-only
            [*git, "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
        ).stdout.strip()
        if Path(top).resolve() != root.resolve():
            return None
        out = subprocess.run(  # noqa: S603 - fixed argv, read-only
            [*git, "ls-files", "-z", "--cached"], capture_output=True, text=True, check=True
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return sorted(name for name in out.split("\0") if name)


def copy_tracked_tree(root: Path, dest: Path, *, ignore: Ignore | None = None) -> None:
    """shutil.copytree(root, dest) limited to git-tracked paths.

    ignore is a shutil.copytree ignore callable that drops tracked paths the test
    does not want (src, tests, images). Tracked files missing from the working
    tree are skipped, as copytree never lists them.
    """
    tracked = tracked_paths(root)
    if tracked is None:
        shutil.copytree(root, dest, ignore=_both(TRANSIENT_IGNORE, ignore))
        return
    files = set(tracked)
    directories = {parent.as_posix() for rel in tracked for parent in Path(rel).parents}
    keep = files | directories
    root_text = os.fspath(root)

    def only_tracked(directory: str, names: list[str]) -> set[str]:
        prefix = os.path.relpath(directory, root_text)
        prefix = "" if prefix == os.curdir else Path(prefix).as_posix() + "/"
        return {name for name in names if prefix + name not in keep}

    shutil.copytree(root, dest, ignore=_both(only_tracked, ignore))


def _both(first: Ignore, second: Ignore | None) -> Ignore:
    if second is None:
        return first

    def ignore(directory: str, names: list[str]) -> set[str]:
        return set(first(directory, names)) | set(second(directory, names))

    return ignore
