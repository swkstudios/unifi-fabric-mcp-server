"""Compare stock/replacement CodeQL results on an already transformed export.

The caller supplies a private scratch export and the pinned CLI. Nothing uploads.
Controls are added only during this invocation and removed even on failure.

A first phase scans the untouched export with the shipped ``python.yml`` and requires
zero results over a complete ``src/`` tree. The second phase plants the controls and
compares the stock suite with the sanitizer-aware suite.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

PRODUCT = {
    "src/unifi_fabric/audit.py",
    "src/unifi_fabric/_stagel.py",
    "src/unifi_fabric/client.py",
    "src/unifi_fabric/families/connector/connector.py",
    "src/unifi_fabric/fingerprint.py",
}
RULES = {
    "clear-text-logging-sensitive-data",
    "clear-text-storage-sensitive-data",
    "weak-sensitive-data-hashing",
}
# Lookalikes of the reviewed sites, appended to the module that holds each site. Only the
# reviewed code may be modeled, so every marked line must still be reported by both suites.
ADMITTED = {
    "src/unifi_fabric/audit.py": "admitted-controls.py.txt",
    "src/unifi_fabric/_stagel.py": "admitted-stagel-controls.py.txt",
}
MARKER = re.compile(r"# B\d+$")


def results(path: Path) -> list[tuple[str, str, int]]:
    data = json.loads(path.read_text())
    found = []
    for run in data["runs"]:
        for item in run["results"]:
            for loc in item["locations"]:
                physical = loc["physicalLocation"]
                found.append(
                    (
                        item["ruleId"],
                        physical["artifactLocation"]["uri"],
                        physical["region"]["startLine"],
                    )
                )
    return found


def rule_name(rule_id: str) -> str:
    return rule_id.split("/", 1)[-1]


def execute(cli: Path, tree: Path, *command: str) -> None:
    print("CodeQL proof step:", command[0], flush=True)
    subprocess.run([str(cli), *command], cwd=tree, check=True)  # noqa: S603


def clean_public_scan(cli: Path, tree: Path, out: Path) -> dict[str, int]:
    """Scan the untouched export with the shipped config: no results, all of src/."""
    database = out / "clean-database"
    sarif = out / "clean.sarif"
    config = tree / ".github/codeql/python.yml"
    execute(
        cli,
        tree,
        "database",
        "create",
        str(database),
        "--language=python",
        "--build-mode=none",
        f"--source-root={tree}",
        f"--codescanning-config={config}",
        "--threads=2",
    )
    # The queries come from the config recorded in the database, as in the workflow.
    execute(
        cli,
        tree,
        "database",
        "analyze",
        str(database),
        "--format=sarifv2.1.0",
        f"--output={sarif}",
        "--threads=2",
        "--ram=4096",
    )
    found = results(sarif)
    info = json.loads((database / "baseline-info.json").read_text())
    scanned = set(info["languages"]["python"]["files"])
    source = {p.relative_to(tree).as_posix() for p in (tree / "src").rglob("*.py")}
    missing = sorted(source - scanned)
    if found or not source or missing:
        raise SystemExit(
            json.dumps({"clean_results": found, "src_not_scanned": missing[:20]}, indent=2)
        )
    # The reviewed exclusions are in force: the fixtures they cover are not scanned.
    if any(name.startswith("tests/") or name == "scripts/install_smoke.py" for name in scanned):
        raise SystemExit("The reviewed exclusions are not in force in the clean scan")
    return {"scanned": len(scanned), "src": len(source)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", required=True, type=Path)
    parser.add_argument("--codeql", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    tree, cli, out = args.tree.resolve(), args.codeql.resolve(), args.out.resolve()
    if tree == out or tree in out.parents or (tree / ".git").exists():
        raise SystemExit("Use an exported tree and a distinct output directory outside it")
    # The operator selects the local CLI; arguments never pass through a shell.
    workflow = (tree / ".github/workflows/codeql-advanced.yml").read_text()
    runners = [line for line in workflow.splitlines() if line.strip().startswith("runs-on:")]
    if len(runners) != 1 or runners[0].strip() != "runs-on: ubuntu-latest":
        raise SystemExit("Proof requires the fixed GitHub-hosted public runner")
    version = json.loads(
        subprocess.check_output([str(cli), "version", "--format=json"], text=True)  # noqa: S603
    )
    if version["version"] != "2.27.4":
        raise SystemExit("Proof requires CodeQL CLI 2.27.4")
    out.mkdir(parents=True, exist_ok=False)
    control = tree / "src/unifi_fabric/zz_codeql_controls.py"
    if control.exists():
        raise SystemExit("Refusing to overwrite an existing control file")
    fixture = Path(__file__).with_name("controls.py.txt").read_text()
    lines = {i for i, line in enumerate(fixture.splitlines(), 1) if "# S" in line}
    originals = {name: (tree / name).read_text() for name in ADMITTED}
    planted = {
        name: original + "\n\n" + Path(__file__).with_name(ADMITTED[name]).read_text()
        for name, original in originals.items()
    }
    admitted_lines = {
        name: {i for i, line in enumerate(source.splitlines(), 1) if MARKER.search(line)}
        for name, source in planted.items()
    }
    admitted_total = sum(len(marked) for marked in admitted_lines.values())

    clean = clean_public_scan(cli, tree, out)
    try:
        control.write_text(fixture)
        for name, source in planted.items():
            (tree / name).write_text(source)
        database = str(out / "database")
        execute(
            cli,
            tree,
            "database",
            "create",
            database,
            "--language=python",
            "--build-mode=none",
            f"--source-root={tree}",
            "--threads=2",
        )
        suites = {
            "base": "codeql/python-queries:codeql-suites/python-code-scanning.qls",
            "head": str(tree / ".github/codeql/sanitizers/sanitizers.qls"),
        }
        summary = {}
        for name, suite in suites.items():
            sarif = out / f"{name}.sarif"
            execute(
                cli,
                tree,
                "database",
                "analyze",
                database,
                suite,
                "--format=sarifv2.1.0",
                f"--output={sarif}",
                "--threads=2",
                "--ram=4096",
                "--rerun",
            )
            found = [r for r in results(sarif) if rule_name(r[0]) in RULES]
            product = [
                r for r in found if r[1] in PRODUCT and r[2] not in admitted_lines.get(r[1], set())
            ]
            admitted = sorted(
                {f"{r[1]}:{r[2]}" for r in found if r[2] in admitted_lines.get(r[1], set())}
            )
            controls = sorted({r[2] for r in found if r[1].endswith("zz_codeql_controls.py")})
            summary[name] = {
                "product": product,
                "controls": controls,
                "admitted_controls": admitted,
            }
        summary["clean_public_scan"] = clean
        (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        expected_admitted = sorted(
            f"{n}:{i}" for n, marked in admitted_lines.items() for i in marked
        )
        valid = (
            len(summary["base"]["product"]) == 5
            and not summary["head"]["product"]
            and set(summary["base"]["controls"]) == lines
            and set(summary["head"]["controls"]) == lines
            and summary["base"]["admitted_controls"] == expected_admitted
            and summary["head"]["admitted_controls"] == expected_admitted
            and admitted_total == 6
        )
        if not valid:
            raise SystemExit(json.dumps(summary, indent=2))
        print(
            "PASS: clean public tree reports zero results with all of src/ scanned; "
            "five baseline findings, zero modeled product findings; "
            "six external and six admitted-module controls found in both scans"
        )
    finally:
        control.unlink(missing_ok=True)
        for name, original in originals.items():
            (tree / name).write_text(original)


if __name__ == "__main__":
    main()
