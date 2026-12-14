"""Compare stock/replacement CodeQL results on an already transformed export.

The caller supplies a private scratch export and the pinned CLI. Nothing uploads.
Controls are added only during this invocation and removed even on failure.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

PRODUCT = {
    "src/unifi_fabric/audit.py",
    "src/unifi_fabric/client.py",
    "src/unifi_fabric/families/connector/connector.py",
    "src/unifi_fabric/fingerprint.py",
}
RULES = {
    "clear-text-logging-sensitive-data",
    "clear-text-storage-sensitive-data",
    "weak-sensitive-data-hashing",
}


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
    audit = tree / "src/unifi_fabric/audit.py"
    original_audit = audit.read_text()
    admitted_fixture = Path(__file__).with_name("admitted-controls.py.txt").read_text()
    audit_source = original_audit + "\n\n" + admitted_fixture
    admitted_lines = {
        i
        for i, line in enumerate(audit_source.splitlines(), 1)
        if line.endswith(("# B1", "# B2", "# B3", "# B4"))
    }

    def run(*command: str) -> None:
        print("CodeQL proof step:", command[0], flush=True)
        subprocess.run([str(cli), *command], cwd=tree, check=True)  # noqa: S603

    try:
        control.write_text(fixture)
        audit.write_text(audit_source)
        database = str(out / "database")
        run(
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
            run(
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
            found = results(sarif)
            product = [
                r
                for r in found
                if r[1] in PRODUCT
                and r[0].split("/", 1)[-1] in RULES
                and not (r[1] == "src/unifi_fabric/audit.py" and r[2] in admitted_lines)
            ]
            admitted = {
                r[2]
                for r in found
                if r[1] == "src/unifi_fabric/audit.py"
                and r[2] in admitted_lines
                and r[0].split("/", 1)[-1] in RULES
            }
            controls = {
                r[2]
                for r in found
                if r[1].endswith("zz_codeql_controls.py") and r[0].split("/", 1)[-1] in RULES
            }
            summary[name] = {
                "product": product,
                "controls": sorted(controls),
                "admitted_controls": sorted(admitted),
            }
        (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        valid = (
            len(summary["base"]["product"]) == 4
            and not summary["head"]["product"]
            and set(summary["base"]["controls"]) == lines
            and set(summary["head"]["controls"]) == lines
            and set(summary["base"]["admitted_controls"]) == admitted_lines
            and set(summary["head"]["admitted_controls"]) == admitted_lines
            and len(admitted_lines) == 4
        )
        if not valid:
            raise SystemExit(json.dumps(summary, indent=2))
        print(
            "PASS: four baseline findings, zero modeled product findings; "
            "five external and four admitted-module controls found in both scans"
        )
    finally:
        control.unlink(missing_ok=True)
        audit.write_text(original_audit)


if __name__ == "__main__":
    main()
