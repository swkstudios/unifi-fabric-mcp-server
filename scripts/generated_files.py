#!/usr/bin/env python3
"""Pack the untracked generated files of one build, and restore them in another job.

One CI job builds the files (``scripts/regen_docs.py --build``) and packs them; every other job
of the run restores that copy instead of building again (``.github/actions/generated-files``).

The pack directory holds ``generated-files.tar`` and ``generated-files.json``: the source tree
the files were built from and the sha256 of each file. ``restore`` fails, and never builds, when

- the checkout's ``HEAD^{tree}`` is not the tree the files were built from;
- a declared output (``generated_manifest.standalone_outputs``) has no file, or a file is not a
  declared output;
- the archive does not hold exactly the listed files, or a restored file has another sha256.

Usage:
    python3 scripts/generated_files.py pack --out DIR
    python3 scripts/generated_files.py restore --from DIR
    python3 scripts/generated_files.py list          # sha256 and path of every built file
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
from collections.abc import Iterable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generated_manifest  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = "generated-files.tar"
RECORD = "generated-files.json"
SELECTION_ARCHIVE = "selection-cache.tar"
SELECTION_CACHE_REL = Path(".pytest_cache") / "unifi-selection"
_SELECTION_CACHE_MEMBER = re.compile(r"^\.pytest_cache/unifi-selection/[0-9a-f]{64}\.json$")
_SELECTION_CALLER_RE = re.compile(r"\b(_tool_classes|for_tools|_cross_tool_invariants_support)\b")
# Conservative fail-closed predicate: only paths known to never be read by any
# generator in ``scripts/regen_docs.py --build`` may skip a detached-worktree rebuild.
_NON_GENERATOR_PREFIXES = (
    "changelog.d/",
    ".github/workflows/",
    ".github/actions/",
    ".github/ISSUE_TEMPLATE/",
)
_NON_GENERATOR_EXACT = frozenset(
    {
        "CHANGELOG.md",
        ".github/dependabot.yml",
        ".github/CODEOWNERS",
    }
)


class GeneratedFilesError(RuntimeError):
    """The generated files are missing, incomplete or not those of this tree."""


def source_tree(root: Path) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD^{tree}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise GeneratedFilesError(f"cannot read the source tree: {result.stderr.strip()}")
    return result.stdout.strip()


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def built_files(root: Path) -> dict[str, str]:
    """``{path: sha256}`` of every built file; a declared output with no file is an error."""
    files: dict[str, str] = {}
    missing = []
    for pattern in generated_manifest.standalone_outputs(root):
        found = [p for p in sorted(root.glob(pattern)) if p.is_file() and not p.is_symlink()]
        if not found:
            missing.append(pattern)
        for path in found:
            files[path.relative_to(root).as_posix()] = digest(path)
    if missing:
        raise GeneratedFilesError(f"not built: {', '.join(missing)}")
    if not files:
        raise GeneratedFilesError("no generated output is declared")
    return dict(sorted(files.items()))


def check_names(names: Iterable[str], patterns: Iterable[str]) -> None:
    """Every name matches a declared output and every declared output has a name."""
    names, patterns = list(names), list(patterns)
    extra = [n for n in names if not any(fnmatch.fnmatchcase(n, p) for p in patterns)]
    if extra:
        raise GeneratedFilesError(f"not a declared generated output: {', '.join(extra)}")
    missing = [p for p in patterns if not any(fnmatch.fnmatchcase(n, p) for n in names)]
    if missing:
        raise GeneratedFilesError(f"missing from the shared files: {', '.join(missing)}")


def selection_cache_files(root: Path) -> list[str]:
    """Repo-relative POSIX paths of warmed selection cache JSON files, if any."""
    cache_dir = root / SELECTION_CACHE_REL
    if not cache_dir.is_dir():
        return []
    out: list[str] = []
    for path in sorted(cache_dir.glob("*.json")):
        if path.is_file() and not path.is_symlink():
            rel = path.relative_to(root).as_posix()
            if _SELECTION_CACHE_MEMBER.fullmatch(rel):
                out.append(rel)
    return out


def selection_test_files(root: Path) -> list[str]:
    """Test files that invoke behaviour-derived tool selection (``_tool_classes``)."""
    folder = root / "tests"
    if not folder.is_dir():
        return []
    found: list[str] = []
    for path in sorted(folder.glob("test_*.py")):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if _SELECTION_CALLER_RE.search(text):
            found.append(path.relative_to(root).as_posix())
    return found


def warm_selection(root: Path, python: str | None = None) -> list[str]:
    """Warm ``.pytest_cache/unifi-selection`` by collecting the selection-driving tests."""
    targets = selection_test_files(root)
    if not targets:
        return []
    env = {**os.environ, "UNIFI_TEST_SELECTION_CACHE": "1"}
    result = subprocess.run(  # noqa: S603 - fixed pytest invocation over repo test files
        [python or sys.executable, "-m", "pytest", "--collect-only", "-q", *targets],
        cwd=root,
        env=env,
        check=False,
    )
    if result.returncode != 0:
        raise GeneratedFilesError(
            f"selection cache warm failed with exit status {result.returncode}"
        )
    return selection_cache_files(root)


def pack(root: Path, out: Path, *, include_selection_cache: bool = False) -> dict[str, str]:
    files = built_files(root)
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out / ARCHIVE, "w") as archive:
        for name in files:
            archive.add(root / name, arcname=name, recursive=False)
    record = {"schema": 1, "source_tree": source_tree(root), "files": files}
    (out / RECORD).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    sel_archive = out / SELECTION_ARCHIVE
    if sel_archive.exists():
        sel_archive.unlink()
    if include_selection_cache:
        cache_files = selection_cache_files(root)
        if cache_files:
            with tarfile.open(sel_archive, "w") as archive:
                for name in cache_files:
                    archive.add(root / name, arcname=name, recursive=False)
    return files


def read_record(source: Path) -> dict:
    try:
        record = json.loads((source / RECORD).read_text())
    except (OSError, ValueError) as exc:
        raise GeneratedFilesError(f"{RECORD} is missing or not JSON: {exc}") from exc
    files = record.get("files") if isinstance(record, dict) else None
    if not isinstance(files, dict) or record.get("schema") != 1:
        raise GeneratedFilesError(f"{RECORD} is not a schema 1 record")
    return record


def restore(root: Path, source: Path) -> dict[str, str]:
    record = read_record(source)
    files: dict[str, str] = record["files"]
    here = source_tree(root)
    if record.get("source_tree") != here:
        raise GeneratedFilesError(
            f"the shared files were built from tree {record.get('source_tree')!r}, "
            f"this checkout is {here}"
        )
    check_names(files, generated_manifest.standalone_outputs(root))
    try:
        with tarfile.open(source / ARCHIVE, "r:") as archive:
            members = archive.getmembers()
            if sorted(m.name for m in members) != sorted(files):
                raise GeneratedFilesError("the archive does not hold exactly the listed files")
            if not all(m.isreg() for m in members):
                raise GeneratedFilesError("the archive holds something other than regular files")
            archive.extractall(root, members=members, filter="data")
    except (OSError, tarfile.TarError) as exc:
        raise GeneratedFilesError(f"cannot extract {ARCHIVE}: {exc}") from exc
    restored = built_files(root)
    if restored != files:
        wrong = sorted(n for n in {*restored, *files} if restored.get(n) != files.get(n))
        raise GeneratedFilesError(f"differs from the shared build: {', '.join(wrong)}")
    _restore_selection_cache(root, source)
    return files


def _restore_selection_cache(dest: Path, source: Path) -> list[str]:
    """Extract optional ``selection-cache.tar`` entries into ``dest`` when present."""
    sel_archive = source / SELECTION_ARCHIVE
    if not sel_archive.is_file():
        return []
    try:
        with tarfile.open(sel_archive, "r:") as archive:
            members = archive.getmembers()
            if not all(m.isreg() and _SELECTION_CACHE_MEMBER.fullmatch(m.name) for m in members):
                raise GeneratedFilesError(
                    f"{SELECTION_ARCHIVE} holds an invalid selection cache member"
                )
            archive.extractall(dest, members=members, filter="data")
            return [m.name for m in members]
    except (OSError, tarfile.TarError) as exc:
        raise GeneratedFilesError(f"cannot extract {SELECTION_ARCHIVE}: {exc}") from exc


def unpack_tree(source: Path, out: Path) -> tuple[int, int]:
    """Unpack ``generated-files.tar`` and optional ``selection-cache.tar`` into ``out``."""
    record = read_record(source)
    files: dict[str, str] = record["files"]
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(source / ARCHIVE, "r:") as archive:
            members = archive.getmembers()
            if sorted(m.name for m in members) != sorted(files):
                raise GeneratedFilesError("the archive does not hold exactly the listed files")
            if not all(m.isreg() for m in members):
                raise GeneratedFilesError("the archive holds something other than regular files")
            archive.extractall(out, members=members, filter="data")
    except (OSError, tarfile.TarError) as exc:
        raise GeneratedFilesError(f"cannot extract {ARCHIVE}: {exc}") from exc
    cache_members = _restore_selection_cache(out, source)
    return len(files), len(cache_members)


def _private_non_generator_rules(root: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Optional private-only non-generator allow/deny prefixes from regen_docs_private.toml."""
    extra = root / "scripts" / "regen_docs_private.toml"
    if not extra.is_file():
        return (), ()
    data = tomllib.loads(extra.read_text(encoding="utf-8"))
    return (
        tuple(data.get("non_generator_prefixes", ())),
        tuple(data.get("generator_prefixes", ())),
    )


def _is_non_generator_path(
    rel: str,
    *,
    extra_allow: tuple[str, ...] = (),
    extra_deny: tuple[str, ...] = (),
) -> bool:
    """True only for paths guaranteed never to affect ``scripts/regen_docs.py --build``."""
    if rel in _NON_GENERATOR_EXACT or rel.startswith(_NON_GENERATOR_PREFIXES):
        return True
    if (
        extra_allow
        and rel.startswith(extra_allow)
        and not (extra_deny and rel.startswith(extra_deny))
    ):
        return True
    if rel.startswith("tests/test_") and rel != "tests/test_spec_conformance.py":
        return True
    return False


def generator_inputs_changed(source_root: Path, base_rev: str, head_rev: str) -> bool:
    """Return True if any path differing between ``base_rev`` and ``head_rev`` may affect build."""
    result = subprocess.run(  # noqa: S603 - fixed git diff
        ["git", "diff", "--name-only", base_rev, head_rev],  # noqa: S607
        cwd=source_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return True
    extra_allow, extra_deny = _private_non_generator_rules(source_root)
    changed = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return any(
        not _is_non_generator_path(rel, extra_allow=extra_allow, extra_deny=extra_deny)
        for rel in changed
    )


def sync_worktree(source_root: Path, target_root: Path, *, python: str | None = None) -> str:
    """Populate generated files in detached ``target_root``: copy when no generator inputs
    differ from ``source_root``'s HEAD, otherwise run ``scripts/regen_docs.py --build``."""
    src_head = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "--verify", "HEAD"],  # noqa: S607
        cwd=source_root,
        capture_output=True,
        text=True,
        check=False,
    )
    dst_head = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "--verify", "HEAD"],  # noqa: S607
        cwd=target_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if (
        src_head.returncode == 0
        and dst_head.returncode == 0
        and not generator_inputs_changed(
            source_root, src_head.stdout.strip(), dst_head.stdout.strip()
        )
    ):
        files = built_files(source_root)
        for rel in files:
            dest = target_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_root / rel, dest)
        return "copied"
    done = subprocess.run(  # noqa: S603 - fixed in-repo build command
        [python or sys.executable, "scripts/regen_docs.py", "--build"],
        cwd=target_root,
        check=False,
    )
    if done.returncode != 0:
        raise GeneratedFilesError(f"worktree rebuild failed with exit status {done.returncode}")
    return "rebuilt"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pack", help="archive the built files with their sha256 list")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument(
        "--include-selection-cache",
        action="store_true",
        help="also archive warmed .pytest_cache/unifi-selection/*.json files when present",
    )
    r = sub.add_parser("restore", help="extract and verify the shared files")
    r.add_argument("--from", dest="source", type=Path, required=True)
    w = sub.add_parser("warm-selection", help="pre-warm .pytest_cache/unifi-selection")
    w.add_argument("--python", default=None, help="interpreter to run pytest collection with")
    u = sub.add_parser(
        "unpack-tree", help="stage an unpacked generated tree (plus optional selection cache)"
    )
    u.add_argument("--from", dest="source", type=Path, required=True)
    u.add_argument("--out", type=Path, required=True)
    s = sub.add_parser(
        "sync-worktree",
        help="populate a detached worktree by copying when no generator inputs changed, else build",
    )
    s.add_argument("--target", type=Path, required=True)
    s.add_argument("--from-root", type=Path, default=ROOT)
    s.add_argument("--python", default=None)
    sub.add_parser("list", help="print the sha256 and path of every built file")
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            files = pack(ROOT, args.out, include_selection_cache=args.include_selection_cache)
        elif args.command == "restore":
            files = restore(ROOT, args.source)
        elif args.command == "warm-selection":
            warmed = warm_selection(ROOT, python=args.python)
            print(f"generated-files: warm-selection: {len(warmed)} cache file(s)")
            return 0
        elif args.command == "unpack-tree":
            n_files, n_cache = unpack_tree(args.source, args.out)
            print(
                f"generated-files: unpack-tree: {n_files} file(s), "
                f"{n_cache} selection cache file(s)"
            )
            return 0
        elif args.command == "sync-worktree":
            mode = sync_worktree(args.from_root, args.target, python=args.python)
            print(f"generated-files: sync-worktree: {mode}")
            return 0
        else:
            files = built_files(ROOT)
            for name, sha in files.items():
                print(f"{sha}  {name}")
            return 0
    except GeneratedFilesError as exc:
        print(f"generated-files: {exc}", file=sys.stderr)
        return 1
    total = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    print(f"generated-files: {args.command}: {len(files)} file(s), list sha256 {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
