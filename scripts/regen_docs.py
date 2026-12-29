#!/usr/bin/env python3
"""Regenerate every generated part of the repository, or check that all of it is current.

One command for editors and CI. It runs each generator in order:

0. ``scripts/gen_membership.py`` (``--check`` only): the explicit inventory, which is written
   by hand, before any generator imports the server, so a tool the inventory does not list,
   one it lists that no step registers, or a wrong step fails there with its own remedy;
1. ``scripts/gen_tools_doc.py``: docs/TOOLS.md, the docs/tools/ pages and the release tool
   count in docs/COVERAGE.md;
2. ``scripts/gen_catalog_figures.py``: the catalog figures, the installation versions, the
   README blocks it owns and docs/site-stats.json;
3. ``scripts/gen_reference_blocks.py``: the reference blocks rendered from the code;
4. the committed baselines rendered from the registrations: the typed tool catalog, the tool
   index, the handler adapters and the tool input schemas;
5. the two lints over the documentation: retired settings and the claims ledger;
6. the baselines rendered from the hermetic tool capture, which is made once for all of them.

Every generated README region, and the one generator that owns it, is listed in ``BLOCKS`` in
scripts/doc_blocks.py. Text outside those blocks is free prose that no generator rewrites.

``--check`` writes nothing. The inventory is checked first and alone. The rest run side by side
in lanes (``LANES``; a script not named there is in the default lane), one interpreter each, so
the generators of a lane share one registry import and the hermetic tool capture is still made
once. A lane stops at its first failing generator, which prints what is stale (with a diff where
it can) and the fix command; the other lanes finish, each lane's output is printed in turn, and
the run exits 1. A lane that does not report completion, crashed or killed, fails the run.
Running without ``--check`` regenerates everything, each generator in its own process (they
write files the next one reads, so no in-process cache may outlive a write). A lint has no
write mode and is skipped there.

``--build`` creates every standalone generated file (untracked and gitignored, see
scripts/generated_manifest.py) from source in dependency order, so a fresh checkout with all of
them deleted builds cleanly; ``--build --runtime-only`` builds only those under
src/unifi_fabric/.

Usage:
    python3 scripts/regen_docs.py          # rewrite every generated figure, pin, block and baseline
    python3 scripts/regen_docs.py --check  # exit 1 if anything generated is stale (CI)
    python3 scripts/regen_docs.py --build  # build the untracked generated files first
"""

from __future__ import annotations

import argparse
import contextlib
import os
import runpy
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIX_COMMAND = "python3 scripts/regen_docs.py"
#: The generators, in the order they run. Each takes ``--check``. The capture-based baseline
#: comes last: importing the hermetic capture harness is the one import the others avoid.
GENERATORS: tuple[str, ...] = (
    # First: it reads the registration from a scratch app, never the server. Every later
    # check imports the server or loads its deferred steps, which a stale inventory breaks
    # with no remedy of its own (the regeneration command below is wrong for an authored file).
    "scripts/gen_membership.py",
    "scripts/gen_tools_doc.py",
    "scripts/gen_catalog_figures.py",
    "scripts/gen_reference_blocks.py",
    "scripts/gen_tool_catalog.py",
    "scripts/gen_tool_index.py",
    "scripts/gen_loaders.py",
    "scripts/gen_handler_adapters.py",
    "scripts/gen_tool_input_schemas.py",
    "scripts/check_retired_settings.py",
    "scripts/docs_claim_ledger.py",
    "scripts/gen_route_manifest.py",
    "scripts/gen_deferred_catalog.py",
    "scripts/gen_discovery_queries.py",
    "scripts/generated_manifest.py",
)
#: The checks that run beside the default lane, by lane name. Generators that share an import or
#: the tool capture belong in one lane; anything not named runs in the default lane.
LANES: dict[str, str] = {
    "scripts/gen_tool_index.py": "tool-index",
    "scripts/gen_tools_doc.py": "figures",
    "scripts/gen_catalog_figures.py": "figures",
    "scripts/gen_route_manifest.py": "capture",
}
DEFAULT_LANE = "default"
#: Checked alone before any lane starts.
FIRST = "scripts/gen_membership.py"
#: The flag that makes a generator write instead of check, where it is not "no flag".
WRITE_FLAGS: dict[str, str] = {
    "scripts/gen_tool_catalog.py": "--write",
    "scripts/gen_tool_index.py": "--write",
    "scripts/gen_deferred_catalog.py": "--generate",
    "scripts/gen_handler_adapters.py": "--write",
    "scripts/gen_tool_input_schemas.py": "--write",
}
#: Lints with no write mode: run by ``--check`` only.
CHECK_ONLY: frozenset[str] = frozenset(
    {
        "scripts/check_retired_settings.py",
        "scripts/docs_claim_ledger.py",
        "scripts/gen_loaders.py",  # the committed map is the source since it was generated once
        "scripts/gen_membership.py",  # the explicit inventory is authored, never generated
        "scripts/generated_manifest.py",  # manifest, .gitignore and untracked-file contract
    }
)
#: What to do when a check-only script fails. Writing regenerates nothing for these, so the
#: command that fixes a generated file is the wrong advice; each script has printed its own
#: findings above the line this text ends.
REMEDIES: dict[str, str] = {
    "scripts/generated_manifest.py": (
        "every generator must declare GENERATED_OUTPUTS, .gitignore must match "
        "the output of its --sync-gitignore mode, and standalone generated "
        "files must remain untracked"
    ),
    "scripts/check_retired_settings.py": (
        "a retired setting name stands outside the changelog (printed above); "
        "remove or reword it in that file by hand"
    ),
    "scripts/docs_claim_ledger.py": (
        "a documented claim is false or stale (printed above); correct the document, or the "
        "code it describes, by hand: no generator writes claims"
    ),
    "scripts/gen_loaders.py": (
        "the committed loader map is the source, not a rendering: edit "
        "src/unifi_fabric/catalog/loaders.py as each difference above says"
    ),
    "scripts/gen_membership.py": (
        "the explicit inventory is the source of each tool's family: edit "
        "src/unifi_fabric/catalog/membership.py as each difference above says (after a family "
        "move, its --generate mode refreshes the steps only)"
    ),
}


#: A maintainer checkout may run more generators after the ones above. They are listed in the
#: optional ``regen_docs_private.toml`` beside this script, which the published tree does not
#: carry: ``generators`` (paths, in order), ``check_only`` (paths), and the ``write_flags``,
#: ``remedies`` and ``lanes`` tables (path = text).
EXTRA = Path(__file__).with_name("regen_docs_private.toml")
if EXTRA.is_file():
    _extra = tomllib.loads(EXTRA.read_text(encoding="utf-8"))
    GENERATORS += tuple(_extra.get("generators", ()))
    WRITE_FLAGS.update(_extra.get("write_flags", {}))
    CHECK_ONLY |= frozenset(_extra.get("check_only", ()))
    REMEDIES.update(_extra.get("remedies", {}))
    LANES.update(_extra.get("lanes", {}))
    _PRIVATE_BUILD_LEAVES: tuple[str, ...] = tuple(_extra.get("build_leaf_generators", ()))
else:
    _PRIVATE_BUILD_LEAVES = ()


@contextlib.contextmanager
def _as_command(path: Path, args: list[str]) -> Iterator[None]:
    """Run in this interpreter as ``python path args`` from the repository root would."""
    argv, cwd, search = sys.argv[:], Path.cwd(), sys.path[:]
    sys.argv = [str(path), *args]
    sys.path.insert(0, str(path.parent))
    os.chdir(ROOT)
    try:
        yield
    finally:
        os.chdir(cwd)
        sys.path[:] = search
        sys.argv = argv


def _run_in_process(script: str, args: list[str]) -> int:
    path = ROOT / script
    with _as_command(path, args):
        try:
            runpy.run_path(str(path), run_name="__main__")
        except SystemExit as stop:
            if stop.code is None:
                return 0
            if isinstance(stop.code, int):
                return stop.code
            print(stop.code, file=sys.stderr)  # what a command prints for SystemExit("text")
            return 1
    return 0


def run(script: str, *, check: bool) -> int:
    """Run one generator from the repository root; its exit code.

    A check runs in this interpreter, sharing the imported registry and the tool capture. A
    write runs in its own process, so it reads what the generators before it wrote.
    """
    args = ["--check"] if check else [WRITE_FLAGS[script]] if script in WRITE_FLAGS else []
    print(f"regen_docs: {script} {' '.join(args)}".rstrip(), file=sys.stderr, flush=True)
    if check:
        return _run_in_process(script, args)
    command = [sys.executable, script, *args]
    return subprocess.run(command, cwd=ROOT, check=False).returncode  # noqa: S603


def lanes(scripts: list[str]) -> dict[str, list[str]]:
    """``scripts`` grouped by lane, keeping their order within each."""
    groups: dict[str, list[str]] = {}
    for script in scripts:
        groups.setdefault(LANES.get(script, DEFAULT_LANE), []).append(script)
    return groups


def _run_in_order(scripts: list[str], *, check: bool) -> bool:
    """Run ``scripts`` one after another, stopping at the first failure; True if all passed."""
    for script in scripts:
        begin = time.monotonic()
        code = run(script, check=check)
        print(f"regen_docs: {script} {time.monotonic() - begin:.1f}s", file=sys.stderr, flush=True)
        if code != 0:
            then = (
                f"failed; {REMEDIES[script]}"
                if check and script in REMEDIES
                else f"stale or broken generated files; fix: {FIX_COMMAND}"
                if check
                else "failed; fix what the messages above name, then run it again"
            )
            print(f"regen_docs: {script} {then}", file=sys.stderr)
            return False
    return True


def _lane_done(count: int) -> str:
    return f"regen_docs: lane complete ({count} generators)"


def _check_in_lanes(groups: dict[str, list[str]]) -> bool:
    """Check each lane in its own interpreter, all at once; True if every lane completed.

    Output goes to a file per lane, so no lane waits on a full pipe, and is printed lane by
    lane. A lane passes only if it exits 0 and says it ran every one of its scripts.
    """
    command = [sys.executable, str(ROOT / "scripts" / "regen_docs.py"), "--check", "--only"]
    env = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"}
    with tempfile.TemporaryDirectory() as logs:
        started = []
        for name, scripts in groups.items():
            log = Path(logs) / f"{name}.log"
            with log.open("wb") as sink:
                child = subprocess.Popen(  # noqa: S603 - this script, on its own list
                    [*command, *scripts], cwd=ROOT, env=env, stdout=sink, stderr=subprocess.STDOUT
                )
            started.append((name, scripts, log, child))
        passed = True
        for name, scripts, log, child in started:
            code = child.wait()
            output = log.read_text(encoding="utf-8", errors="replace")
            print(f"regen_docs: lane {name}\n{output}", end="", file=sys.stderr, flush=True)
            if code != 0 or _lane_done(len(scripts)) not in output.splitlines():
                print(
                    f"regen_docs: lane {name} failed (exit {code}): {' '.join(scripts)}",
                    file=sys.stderr,
                )
                passed = False
    return passed


#: Parallel build waves for ``--build``. Steps in the same wave write disjoint outputs and
#: depend only on earlier waves, so each wave runs its generators in parallel subprocesses.
#: Any step not listed in a wave runs serially in its declared order after earlier waves.
_BUILD_WAVES: tuple[tuple[str, ...], ...] = (
    # Wave 1: generates _generated/tool_index.py (imported by server.py).
    ("scripts/gen_tool_index.py",),
    # Wave 2: generates _api_source_table.py (read by request_policy.catalog_from_tools
    # whenever a downstream generator imports server.py and lists/inspects tools).
    ("tests/api_sources_gen.py",),
    # Wave 3: generates _spec_limits_table.py (read by server middleware when
    # tool_shapes_gen.py probes tools in Wave 4).
    ("tests/spec_limits_gen.py",),
    # Wave 4: independent outputs that run after _spec_limits_table.py is generated;
    # tool_shapes_gen.py reads _spec_limits_table.py while gen_route_manifest.py writes
    # its own disjoint output atomically.
    (
        "tests/tool_shapes_gen.py",
        "scripts/gen_route_manifest.py",
    ),
    # Wave 5: writes catalog/deferred.json (read by server.py, so run isolated).
    ("scripts/gen_deferred_catalog.py",),
    # Wave 6: reads generated_api_facts + deferred.json, writes _generated/catalog.json.
    ("scripts/gen_tool_catalog.py",),
    # Wave 7: reads _generated/catalog.json, writes _generated/adapters/*.py.
    ("scripts/gen_handler_adapters.py",),
    # Wave 8: independent read-only doc/fixture leaves with disjoint outputs;
    # run in one shared Python process so server/catalog imports happen once.
    (
        "scripts/gen_tool_input_schemas.py",
        "scripts/gen_discovery_queries.py",
        "scripts/gen_tools_doc.py",
        "scripts/gen_catalog_figures.py",
        *_PRIVATE_BUILD_LEAVES,
    ),
)
#: Build waves whose steps are read-only leaf consumers of earlier waves and may share one
#: interpreter process to avoid repeating cold ``unifi_fabric.server`` imports.
_SHARED_BUILD_WAVES: frozenset[int] = frozenset({len(_BUILD_WAVES) - 1})


def _group_build_waves(
    steps: tuple[tuple[str, tuple[str, ...]], ...],
) -> list[list[tuple[str, tuple[str, ...]]]]:
    """Group ``steps`` into ordered waves, preserving serial order for unlisted scripts."""
    wave_of: dict[str, int] = {
        script: idx for idx, members in enumerate(_BUILD_WAVES) for script in members
    }
    waves: list[list[tuple[str, tuple[str, ...]]]] = []
    cur_wave: int | None = None
    for step in steps:
        idx = wave_of.get(step[0])
        if idx is not None and idx == cur_wave:
            waves[-1].append(step)
        else:
            waves.append([step])
            cur_wave = idx
    return waves


def _is_shared_build_wave(wave: list[tuple[str, tuple[str, ...]]]) -> bool:
    if len(wave) <= 1:
        return False
    wave_of = {script: idx for idx, members in enumerate(_BUILD_WAVES) for script in members}
    indices = {wave_of.get(script) for script, _ in wave}
    return len(indices) == 1 and next(iter(indices)) in _SHARED_BUILD_WAVES


def _run_build_batch(specs: list[str]) -> int:
    """Run a sequence of ``script::arg1::arg2`` build steps inside one interpreter process."""
    for spec in specs:
        parts = spec.split("::")
        script, step_args = parts[0], parts[1:]
        begin = time.monotonic()
        print(
            f"regen_docs: build (shared) {script} {' '.join(step_args)}".rstrip(),
            file=sys.stderr,
            flush=True,
        )
        code = _run_in_process(script, step_args)
        print(
            f"regen_docs: {script} {time.monotonic() - begin:.1f}s",
            file=sys.stderr,
            flush=True,
        )
        if code != 0:
            print(
                f"regen_docs: {script} failed during --build; fix the errors above and retry",
                file=sys.stderr,
            )
            return code
    return 0


def _run_build_wave(wave: list[tuple[str, tuple[str, ...]]], env: dict[str, str]) -> bool:
    """Run one build wave: single-step waves run directly; shared leaf waves share one process;
    other multi-step waves run in parallel subprocesses."""
    if _is_shared_build_wave(wave):
        specs = ["::".join((script, *step_args)) for script, step_args in wave]
        code = subprocess.run(  # noqa: S603 - this script, on its own list
            [sys.executable, str(ROOT / "scripts" / "regen_docs.py"), "--build-batch", *specs],
            cwd=ROOT,
            env=env,
            check=False,
        ).returncode
        return code == 0
    if len(wave) == 1:
        script, step_args = wave[0]
        print(
            f"regen_docs: build {script} {' '.join(step_args)}".rstrip(),
            file=sys.stderr,
            flush=True,
        )
        code = subprocess.run(  # noqa: S603
            [sys.executable, script, *step_args], cwd=ROOT, env=env, check=False
        ).returncode
        if code != 0:
            print(
                f"regen_docs: {script} failed during --build; fix the errors above and retry",
                file=sys.stderr,
            )
            return False
        return True

    with tempfile.TemporaryDirectory() as logs:
        started: list[tuple[str, Path, subprocess.Popen[bytes]]] = []
        for idx, (script, step_args) in enumerate(wave):
            print(
                f"regen_docs: build {script} {' '.join(step_args)}".rstrip(),
                file=sys.stderr,
                flush=True,
            )
            log = Path(logs) / f"{idx}.log"
            with log.open("wb") as sink:
                child = subprocess.Popen(  # noqa: S603
                    [sys.executable, script, *step_args],
                    cwd=ROOT,
                    env=env,
                    stdout=sink,
                    stderr=subprocess.STDOUT,
                )
            started.append((script, log, child))
        ok = True
        for script, log, child in started:
            code = child.wait()
            output = log.read_text(encoding="utf-8", errors="replace")
            if output:
                print(output, end="", file=sys.stderr, flush=True)
            if code != 0:
                print(
                    f"regen_docs: {script} failed during --build; fix the errors above and retry",
                    file=sys.stderr,
                )
                ok = False
        return ok


def _bootstrap_build(*, runtime_only: bool = False) -> int:
    """Build the untracked generated files in dependency order, from source alone.

    The steps are ``generated_manifest.build_steps``: each generator writes only its own
    untracked output (``--standalone`` for the ones that also own tracked prose), so a fresh
    checkout with every generated file deleted builds cleanly and a second run changes nothing.
    """
    sys.path.insert(0, str(ROOT / "scripts"))
    import generated_manifest

    steps = generated_manifest.build_steps(ROOT, runtime_only=runtime_only)
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(ROOT), str(ROOT / "scripts")]),
    }
    generated_manifest.ensure_bootstrap_stubs(ROOT)
    started = time.monotonic()
    for wave in _group_build_waves(steps):
        if not _run_build_wave(wave, env):
            return 1
    kind = "runtime generated files" if runtime_only else "generated files"
    print(
        f"regen_docs: built {kind} ({len(steps)} generators, {time.monotonic() - started:.1f}s)",
        file=sys.stderr,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--check", action="store_true", help="write nothing; exit 1 if anything is stale"
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="build every untracked generated file from source, in topological order",
    )
    parser.add_argument(
        "--runtime-only",
        action="store_true",
        help="with --build, build only the runtime artifacts under src/unifi_fabric/",
    )
    # How --check starts one of its lanes, and how --build runs a shared leaf wave.
    parser.add_argument("--only", nargs="+", help=argparse.SUPPRESS)
    parser.add_argument("--build-batch", nargs="+", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.build_batch:
        return _run_build_batch(args.build_batch)
    if args.build:
        if args.check or args.only:
            parser.error("--build does not combine with --check")
        return _bootstrap_build(runtime_only=args.runtime_only)
    if args.runtime_only:
        parser.error("--runtime-only is for --build")
    if args.only:
        if not args.check:
            parser.error("--only is for --check")
        if not _run_in_order(args.only, check=True):
            return 1
        print(_lane_done(len(args.only)), file=sys.stderr)
        return 0
    started = time.monotonic()
    scripts = [script for script in GENERATORS if args.check or script not in CHECK_ONLY]
    if args.check:
        first = [script for script in scripts if script == FIRST]
        rest = [script for script in scripts if script != FIRST]
        passed = _run_in_order(first, check=True)
        if passed:
            groups = lanes(rest)
            passed = _check_in_lanes(groups) if len(groups) > 1 else _run_in_order(rest, check=True)
    else:
        passed = _run_in_order(scripts, check=False)
    if not passed:
        return 1
    done = "generated files are current" if args.check else "everything regenerated"
    print(
        f"regen_docs: {done} ({len(scripts)} generators, {time.monotonic() - started:.1f}s)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
