"""``copy_tracked_tree`` never reads an untracked file, so a vanishing one cannot fail a copy.

The flake this guards: under ``pytest -n`` with coverage, other workers create and delete
``.coverage.<host>.pid<pid>.<rand>`` files in the repository root while a test copies the
whole root; ``shutil.copytree`` listed one, it vanished, and the copy raised ``shutil.Error``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

from tests._tracked_tree import TRANSIENT_IGNORE, copy_tracked_tree, tracked_paths

GIT = shutil.which("git") or "/usr/bin/git"
COVERAGE_NAME = ".coverage.host.pid4242.abc123"


def _git(cwd: Path, *args: str) -> None:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    subprocess.run(  # noqa: S603 - fixed git argv in a scratch repository
        [GIT, *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "docs").mkdir(parents=True)
    (root / "tracked.txt").write_text("tracked")
    (root / "docs" / "guide.md").write_text("guide")
    (root / "skipme.txt").write_text("tracked but unwanted")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "base")
    return root


def _names(tree: Path) -> list[str]:
    return sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file())


def _vanish_after_listing(monkeypatch: pytest.MonkeyPatch, victims: list[Path]) -> None:
    """Delete ``victims`` right after ``copytree`` lists a directory: the race, made certain."""
    real_scandir = os.scandir

    def scandir(path: str | os.PathLike[str]):  # type: ignore[no-untyped-def]
        with real_scandir(path) as handle:
            entries = list(handle)
        for victim in victims:
            victim.unlink(missing_ok=True)
        monkeypatch.setattr(shutil.os, "scandir", real_scandir)  # the race happens once
        return _Listing(entries)

    monkeypatch.setattr(shutil.os, "scandir", scandir)


class _Listing:
    def __init__(self, entries: list[os.DirEntry[str]]) -> None:
        self.entries = entries

    def __enter__(self) -> list[os.DirEntry[str]]:
        return self.entries

    def __exit__(self, *exc: object) -> None:
        return None


def test_copies_only_tracked_files(repo: Path, tmp_path: Path) -> None:
    (repo / COVERAGE_NAME).write_text("data")
    (repo / ".pytest_cache").mkdir()
    (repo / ".pytest_cache" / "v").write_text("cache")
    (repo / "docs" / "scratch.tmp").write_text("temp")
    copy_tracked_tree(repo, tmp_path / "copy")
    assert _names(tmp_path / "copy") == ["docs/guide.md", "skipme.txt", "tracked.txt"]


def test_caller_ignore_drops_tracked_paths(repo: Path, tmp_path: Path) -> None:
    copy_tracked_tree(repo, tmp_path / "copy", ignore=shutil.ignore_patterns("skipme.txt", "docs"))
    assert _names(tmp_path / "copy") == ["tracked.txt"]


def test_working_tree_edits_to_tracked_files_are_copied(repo: Path, tmp_path: Path) -> None:
    (repo / "tracked.txt").write_text("edited after commit")
    (repo / "docs" / "guide.md").unlink()
    copy_tracked_tree(repo, tmp_path / "copy")
    assert (tmp_path / "copy" / "tracked.txt").read_text() == "edited after commit"
    assert not (tmp_path / "copy" / "docs" / "guide.md").exists()


def test_untracked_file_vanishing_between_listing_and_copy_is_harmless(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coverage = repo / COVERAGE_NAME
    coverage.write_text("data")
    _vanish_after_listing(monkeypatch, [coverage])
    copy_tracked_tree(repo, tmp_path / "copy")
    assert not coverage.exists()
    assert _names(tmp_path / "copy") == ["docs/guide.md", "skipme.txt", "tracked.txt"]


def test_plain_copytree_fails_on_the_same_vanishing_file(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the pre-fix whole-root copy raises exactly as the failing CI job did."""
    coverage = repo / COVERAGE_NAME
    coverage.write_text("data")
    _vanish_after_listing(monkeypatch, [coverage])
    with pytest.raises(shutil.Error, match=r"\.coverage\."):
        shutil.copytree(repo, tmp_path / "copy", ignore=shutil.ignore_patterns(".git"))


def test_copy_survives_workers_creating_and_deleting_coverage_files(
    repo: Path, tmp_path: Path
) -> None:
    stop = threading.Event()

    def churn() -> None:
        counter = 0
        while not stop.is_set():
            counter += 1
            path = repo / f".coverage.host.pid{counter}.rand"
            path.write_text("data")
            path.unlink()

    worker = threading.Thread(target=churn)
    worker.start()
    try:
        for attempt in range(25):
            copy_tracked_tree(repo, tmp_path / f"copy{attempt}")
    finally:
        stop.set()
        worker.join()
    assert _names(tmp_path / "copy24") == ["docs/guide.md", "skipme.txt", "tracked.txt"]


def test_tracked_paths_lists_git_files_and_not_the_rest(repo: Path) -> None:
    (repo / COVERAGE_NAME).write_text("data")
    assert tracked_paths(repo) == ["docs/guide.md", "skipme.txt", "tracked.txt"]


def test_falls_back_to_a_filtered_walk_when_git_cannot_answer(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    for name in (".coverage", COVERAGE_NAME, "module.pyc"):
        (source / name).write_text("runtime")
    (source / "__pycache__").mkdir()
    (source / "__pycache__" / "entry").write_text("runtime")
    (source / "plain.txt").write_text("kept")
    assert tracked_paths(source) is None
    copy_tracked_tree(source, tmp_path / "copy")
    assert _names(tmp_path / "copy") == ["plain.txt"]
    assert TRANSIENT_IGNORE(str(source), [".coverage"]) == {".coverage"}
