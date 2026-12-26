"""One job builds the generated files; every other job of the run restores that copy.

``scripts/generated_files.py restore`` must never accept files of another tree, a partial set
or changed bytes, and must never build: a job that cannot restore fails.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from tests._ci_actions import local_action

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import generated_files as shared  # noqa: E402

GIT = shutil.which("git") or "/usr/bin/git"
OUTPUTS = {
    "docs/tools.json": '{"tools": 2}\n',
    "src/gen/a.py": "A = 1\n",
    "src/gen/b.py": "B = 2\n",
}
PATTERNS = ("docs/tools.json", "src/gen/*.py")
ACTION = local_action("./.github/actions/generated-files")


def _git(root: Path, *args: str) -> None:
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid")
    subprocess.run([GIT, *identity, *args], cwd=root, check=True, capture_output=True)  # noqa: S603


def _checkout(root: Path, source: str = "x = 1\n") -> Path:
    """A committed source tree with no generated file in it."""
    root.mkdir()
    (root / "source.py").write_text(source)
    _git(root, "init", "-q")
    _git(root, "add", "source.py")
    _git(root, "commit", "-q", "--no-gpg-sign", "-m", "source")
    return root


def _build(root: Path) -> None:
    for name, text in OUTPUTS.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)


@pytest.fixture
def packed(tmp_path, monkeypatch):
    monkeypatch.setattr(
        shared.generated_manifest, "standalone_outputs", lambda root=None: list(PATTERNS)
    )
    built = _checkout(tmp_path / "built")
    _build(built)
    out = tmp_path / "artifact"
    shared.pack(built, out)
    return out


def _edit_record(source: Path, **change) -> None:
    path = source / shared.RECORD
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))


def test_another_checkout_of_the_same_tree_gets_identical_files(packed, tmp_path):
    other = _checkout(tmp_path / "other")
    files = shared.restore(other, packed)
    assert sorted(files) == sorted(OUTPUTS)
    assert {name: (other / name).read_text() for name in OUTPUTS} == OUTPUTS


def test_a_stale_file_in_the_checkout_is_replaced_and_an_extra_one_refused(packed, tmp_path):
    other = _checkout(tmp_path / "other")
    _build(other)
    (other / "src/gen/a.py").write_text("A = 9\n")
    shared.restore(other, packed)
    assert (other / "src/gen/a.py").read_text() == OUTPUTS["src/gen/a.py"]
    (other / "src/gen/retired.py").write_text("OLD = 1\n")
    with pytest.raises(shared.GeneratedFilesError, match=r"differs.*src/gen/retired\.py"):
        shared.restore(other, packed)


def test_files_of_another_source_tree_are_refused(packed, tmp_path):
    other = _checkout(tmp_path / "other", source="x = 2\n")
    with pytest.raises(shared.GeneratedFilesError, match="built from tree"):
        shared.restore(other, packed)
    assert not (other / "docs").exists()


def test_a_build_that_misses_a_declared_output_is_not_packed(packed, tmp_path):
    partial = _checkout(tmp_path / "partial")
    _build(partial)
    (partial / "docs/tools.json").unlink()
    with pytest.raises(shared.GeneratedFilesError, match=r"not built: docs/tools\.json"):
        shared.pack(partial, tmp_path / "out")


def test_changed_bytes_are_refused(packed, tmp_path):
    record = json.loads((packed / shared.RECORD).read_text())
    _edit_record(packed, files={**record["files"], "src/gen/a.py": "0" * 64})
    with pytest.raises(shared.GeneratedFilesError, match=r"differs.*src/gen/a\.py"):
        shared.restore(_checkout(tmp_path / "other"), packed)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"schema": 2}, "schema 1"),
        ({"files": []}, "schema 1"),
        ({"files": {"docs/tools.json": "0" * 64}}, "missing from the shared files"),
        ({"files": {"source.py": "0" * 64}}, "not a declared generated output"),
    ],
)
def test_a_wrong_record_is_refused(packed, tmp_path, change, message):
    _edit_record(packed, **change)
    with pytest.raises(shared.GeneratedFilesError, match=message):
        shared.restore(_checkout(tmp_path / "other"), packed)


def test_the_archive_holds_exactly_the_listed_regular_files(packed, tmp_path):
    other = _checkout(tmp_path / "other")
    with tarfile.open(packed / shared.ARCHIVE, "a") as archive:
        archive.add(other / "source.py", arcname="../escape.py")
    with pytest.raises(shared.GeneratedFilesError, match="exactly the listed files"):
        shared.restore(other, packed)
    with tarfile.open(packed / shared.ARCHIVE, "w") as archive:
        for name in OUTPUTS:
            member = tarfile.TarInfo(name)
            member.type, member.linkname = tarfile.SYMTYPE, "/etc/hosts"
            archive.addfile(member)
    with pytest.raises(shared.GeneratedFilesError, match="regular files"):
        shared.restore(other, packed)


@pytest.mark.parametrize("name", [shared.ARCHIVE, shared.RECORD])
def test_a_missing_part_of_the_artifact_is_refused(packed, tmp_path, name):
    (packed / name).unlink()
    with pytest.raises(shared.GeneratedFilesError):
        shared.restore(_checkout(tmp_path / "other"), packed)


def test_the_command_fails_with_the_reason(tmp_path, capsys):
    assert shared.main(["restore", "--from", str(tmp_path / "absent")]) == 1
    assert shared.RECORD in capsys.readouterr().err


def test_the_action_builds_in_one_mode_only_and_restore_never_builds():
    steps = ACTION["runs"]["steps"]
    for step in steps[1:]:
        text = step.get("run", "") + step.get("uses", "")
        mode = "build" if ("--build" in text or "upload-artifact" in text) else "restore"
        assert step["if"] == f"inputs.mode == '{mode}'", step
    assert sum("--build" in step.get("run", "") for step in steps) == 1
    assert "exit 1" in steps[0]["run"] and 'if [ -z "$ARTIFACT" ]' in steps[0]["run"]


def test_selection_cache_packs_restores_and_unpacks_into_tree(tmp_path, monkeypatch):
    monkeypatch.setattr(
        shared.generated_manifest, "standalone_outputs", lambda root=None: list(PATTERNS)
    )
    built = _checkout(tmp_path / "built")
    _build(built)
    cache_file = built / shared.SELECTION_CACHE_REL / ("a" * 64 + ".json")
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_file.write_text('{"format": 1, "selections": {}}\n', encoding="utf-8")
    out = tmp_path / "artifact"
    shared.pack(built, out, include_selection_cache=True)
    assert (out / shared.SELECTION_ARCHIVE).is_file()

    other = _checkout(tmp_path / "other")
    shared.restore(other, out)
    restored_cache = other / shared.SELECTION_CACHE_REL / ("a" * 64 + ".json")
    assert restored_cache.read_text(encoding="utf-8") == cache_file.read_text(encoding="utf-8")

    tree = tmp_path / "tree"
    n_files, n_cache = shared.unpack_tree(out, tree)
    assert n_files == len(OUTPUTS)
    assert n_cache == 1
    assert (tree / shared.SELECTION_CACHE_REL / ("a" * 64 + ".json")).is_file()


def test_sync_worktree_copies_when_only_non_generator_paths_changed(tmp_path, monkeypatch):
    monkeypatch.setattr(
        shared.generated_manifest, "standalone_outputs", lambda root=None: list(PATTERNS)
    )
    repo = _checkout(tmp_path / "repo")
    _build(repo)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_example.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    _git(repo, "add", "tests/test_example.py")
    _git(repo, "commit", "-q", "--no-gpg-sign", "-m", "test only")
    target = tmp_path / "detached"
    _git(repo, "worktree", "add", "--detach", str(target), "HEAD~1")
    try:
        assert shared.sync_worktree(repo, target) == "copied"
        assert {name: (target / name).read_text() for name in OUTPUTS} == OUTPUTS
    finally:
        _git(repo, "worktree", "remove", "--force", str(target))


def test_generator_inputs_changed_is_fail_closed_for_src_and_scripts(tmp_path):
    repo = _checkout(tmp_path / "repo")
    (repo / "src").mkdir()
    (repo / "src" / "mod.py").write_text("X = 1\n", encoding="utf-8")
    _git(repo, "add", "src/mod.py")
    _git(repo, "commit", "-q", "--no-gpg-sign", "-m", "src change")
    assert shared.generator_inputs_changed(repo, "HEAD~1", "HEAD") is True


def test_selection_test_files_discovers_real_tool_class_callers():
    found = shared.selection_test_files(ROOT)
    assert len(found) >= 20
    assert "tests/test_cross_tool_chokepoints.py" in found
