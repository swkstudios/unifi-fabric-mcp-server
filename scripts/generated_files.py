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
import subprocess
import sys
import tarfile
from collections.abc import Iterable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generated_manifest  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = "generated-files.tar"
RECORD = "generated-files.json"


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


def pack(root: Path, out: Path) -> dict[str, str]:
    files = built_files(root)
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out / ARCHIVE, "w") as archive:
        for name in files:
            archive.add(root / name, arcname=name, recursive=False)
    record = {"schema": 1, "source_tree": source_tree(root), "files": files}
    (out / RECORD).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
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
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pack", help="archive the built files with their sha256 list")
    p.add_argument("--out", type=Path, required=True)
    r = sub.add_parser("restore", help="extract and verify the shared files")
    r.add_argument("--from", dest="source", type=Path, required=True)
    sub.add_parser("list", help="print the sha256 and path of every built file")
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            files = pack(ROOT, args.out)
        elif args.command == "restore":
            files = restore(ROOT, args.source)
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
