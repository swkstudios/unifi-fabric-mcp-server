#!/usr/bin/env python3
"""Identify a transformed public tree and prove the sharded public test run tested it.

Standard-library content identity and sharded-test proof for public release trees.

* ``digest TREE [--out FILE]``: the tree's content digest. The manifest is one line per
  file, sorted by path: ``<mode> <sha256 or link target> <path>``, where mode is ``100644``,
  ``100755`` or ``120000`` (a symlink, whose target is percent-encoded so that a space in it
  cannot blur the field boundary). It covers exactly what ``scripts/test_transformed_tree.sh``
  snapshots: everything except ``.git`` and the tool caches it also excludes (``.venv``,
  ``__pycache__``, ``.pytest_cache``, ``.mypy_cache``, ``.ruff_cache``, ``.hypothesis``) at any
  depth. The digest is independent of timestamps, owners and archive format, so the prep
  job, every shard and the release job can compare one string. ``--out`` also writes
  ``{"tree_format": 1, "tree_sha256": ..., "files": ..., "bytes": ...}``.
* ``expect TREE SHA256``: exit 1 unless the tree's digest equals SHA256.
* ``check-shards --expected SHA256 --shards N --selected DIR --anchor-tree FILE --out FILE``:
  the aggregate's tree check. ``DIR/K/tree.json`` must exist for every K in 1..N, no other
  entry may exist, and every digest (the shards' and the anchor's) must equal the expected
  one. Writes the tree proof record to ``--out`` and prints the attested digest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import quote

#: ``tree_format`` (not ``format``): shard_partition.py treats every JSON file with
#: ``"format": 1`` under a shard directory as a shard report.
FORMAT = 1
#: Directory names excluded at any depth: the snapshot ``test_transformed_tree.sh`` takes
#: leaves them out too.
EXCLUDED = frozenset(
    {".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis"}
)
SHA256 = re.compile(r"[0-9a-f]{64}")


#: Characters left as they are in a symlink target (everything a normal relative path uses).
_LINK_SAFE = "/._-+@,:=~"


def _file_digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def manifest(tree: Path) -> list[str]:
    """The sorted manifest lines of ``tree`` (see the module docstring)."""
    lines: list[tuple[bytes, str]] = []
    for base, dirs, files in os.walk(tree, followlinks=False):
        dirs[:] = [d for d in dirs if d not in EXCLUDED]
        for name in [*files, *(d for d in dirs if (Path(base) / d).is_symlink())]:
            path = Path(base) / name
            rel = path.relative_to(tree).as_posix()
            if path.is_symlink():
                # Percent-encode the target so a space (or newline) in it cannot shift the
                # field boundary: ``120000 a b c`` must not read as two different links.
                # An ordinary target ("src/a.py") encodes to itself.
                entry = f"120000 {quote(os.readlink(path), safe=_LINK_SAFE)} {rel}"
            else:
                mode = "100755" if path.stat().st_mode & stat.S_IXUSR else "100644"
                entry = f"{mode} {_file_digest(path)} {rel}"
            lines.append((rel.encode("utf-8", "surrogateescape"), entry))
    return [entry for _, entry in sorted(lines)]


def tree_record(tree: Path) -> dict:
    """``{"tree_format", "tree_sha256", "files", "bytes"}`` of the tree."""
    if not tree.is_dir():
        raise SystemExit(f"public_tree_proof: {tree} is not a directory")
    lines = manifest(tree)
    if not lines:
        raise SystemExit(f"public_tree_proof: {tree} holds no files")
    total = sum(
        (tree / line.split(" ", 2)[2]).lstat().st_size for line in lines if line[:6] != "120000"
    )
    digest = hashlib.sha256("\n".join(lines).encode("utf-8", "surrogateescape")).hexdigest()
    return {"tree_format": FORMAT, "tree_sha256": digest, "files": len(lines), "bytes": total}


def check_shards(
    expected: str,
    n: int,
    selected: Path,
    anchor: Mapping | None,
) -> tuple[dict, list[str]]:
    """The tree proof of one run: ``(record, errors)``; empty ``errors`` means every shard
    and the anchor tested the expected tree."""
    errors: list[str] = []
    if not SHA256.fullmatch(expected):
        errors.append(f"the expected tree digest {expected!r} is not a sha256")
    digests: dict[str, str | None] = {}
    present = sorted(p.name for p in selected.iterdir()) if selected.is_dir() else []
    wanted = [str(k) for k in range(1, n + 1)]
    extra = [name for name in present if name not in wanted]
    if extra:
        errors.append(f"unexpected shard entries {extra}")
    for k in wanted:
        path = selected / k / "tree.json"
        digests[k] = None
        if not path.is_file():
            errors.append(f"shard {k}/{n} has no tree.json")
            continue
        try:
            data = json.loads(path.read_text())
        except ValueError:
            errors.append(f"shard {k}/{n}: tree.json is not JSON")
            continue
        if not isinstance(data, dict) or data.get("tree_format") != FORMAT:
            errors.append(f"shard {k}/{n}: tree.json has the wrong format")
            continue
        value = data.get("tree_sha256")
        digests[k] = value if isinstance(value, str) else None
        if value != expected:
            errors.append(f"shard {k}/{n} tested tree {value!r}, not {expected}")
    anchor_value = anchor.get("tree_sha256") if isinstance(anchor, Mapping) else None
    if anchor_value != expected:
        errors.append(f"the anchor collected tree {anchor_value!r}, not {expected}")
    record = {
        "tree_format": FORMAT,
        "expected_tree_sha256": expected,
        "anchor_tree_sha256": anchor_value,
        "shard_tree_sha256": digests,
        "ok": not errors,
        "errors": errors,
    }
    return record, errors


def _main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    one = sub.add_parser("digest")
    one.add_argument("tree", type=Path)
    one.add_argument("--out", type=Path)
    expect = sub.add_parser("expect")
    expect.add_argument("tree", type=Path)
    expect.add_argument("sha256")
    shards = sub.add_parser("check-shards")
    shards.add_argument("--expected", required=True)
    shards.add_argument("--shards", required=True, type=int)
    shards.add_argument("--selected", required=True, type=Path)
    shards.add_argument("--anchor-tree", required=True, type=Path)
    shards.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    if args.command == "digest":
        record = tree_record(args.tree)
        if args.out:
            args.out.write_text(json.dumps(record, indent=1))
        print(record["tree_sha256"])
        return 0
    if args.command == "expect":
        record = tree_record(args.tree)
        if not SHA256.fullmatch(args.sha256) or record["tree_sha256"] != args.sha256:
            print(
                f"public_tree_proof: tree digest {record['tree_sha256']} is not the expected"
                f" {args.sha256!r}",
                file=sys.stderr,
            )
            return 1
        print(f"public tree {record['tree_sha256']} ({record['files']} files)")
        return 0
    anchor = None
    if args.anchor_tree.is_file():
        try:
            anchor = json.loads(args.anchor_tree.read_text())
        except ValueError:
            anchor = None
    record, errors = check_shards(args.expected, args.shards, args.selected, anchor)
    args.out.write_text(json.dumps(record, indent=1))
    for error in errors:
        print(f"tree proof: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"tree proof: {args.shards} shards and the anchor tested tree {args.expected}")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
