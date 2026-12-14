#!/usr/bin/env bash
# Verify independently supplied image identity; copy only after authenticated run lookup.
# Usage: promote_image.sh verify CONTRACT [AUTHENTICATED_RUN_JSON]
#        RELEASE_IMAGE_PROMOTE=true promote_image.sh copy CONTRACT SOURCE_REPOSITORY ARTIFACT_ID
# CONTRACT contains evidence, expected, and trusted_run. For copy, trusted_run is
# ALWAYS replaced by a fresh authenticated Actions API response, never the receipt.
set -euo pipefail

verify_contract() {
  python3 - "$@" <<'PY'
import json
import re
import sys
from pathlib import Path

PLATFORMS = {"linux/amd64", "linux/arm64"}


def fail(message):
    raise ValueError(message)


def installed(value):
    if not isinstance(value, dict) or set(value) != PLATFORMS:
        fail("installed platform sets are incomplete")
    result = {}
    for platform, rows in value.items():
        if not isinstance(rows, list) or not rows or len(rows) > 10000:
            fail("installed set is empty or invalid")
        packages = {}
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"name", "version"}:
                fail("installed package record is invalid")
            name, version = row["name"], row["version"]
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
                fail("installed package name is invalid")
            if not isinstance(version, str) or not version or any(c.isspace() for c in version):
                fail("installed package version is invalid")
            name = re.sub(r"[-_.]+", "-", name).lower()
            if name in packages:
                fail("installed package appears twice")
            packages[name] = version
        result[platform] = packages
    return result


def read(path):
    path = Path(path)
    if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        fail("image evidence exceeds the input byte limit")
    return json.loads(path.read_text())


def verify(payload, run):
    if not isinstance(payload, dict):
        fail("image evidence must be an object")
    expected, record = payload.get("expected"), payload.get("evidence")
    if not isinstance(expected, dict) or not isinstance(record, dict):
        fail("image evidence or independent expectation is missing")
    for field in ("source_head", "source_tree"):
        if not isinstance(expected.get(field), str) or not re.fullmatch(r"[0-9a-f]{40}", expected[field]):
            fail("bridge expectation is invalid")
    for field in ("public_tree_sha256", "transform_sha256", "lock_sha256"):
        if not isinstance(expected.get(field), str) or not re.fullmatch(r"[0-9a-f]{64}", expected[field]):
            fail("bridge or lock expectation is invalid")
    digest = expected.get("index_digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        fail("index_digest expectation is invalid")
    if type(record.get("format")) is not int or record["format"] != 1:
        fail("image evidence format is missing or unsupported")
    if record.get("build_context") != "transformed-public-tree":
        fail("image build context is not the transformed public tree")
    wanted = {key: expected[key] for key in (
        "source_head", "source_tree", "public_tree_sha256", "transform_sha256"
    )}
    if record.get("bridge") != wanted:
        fail("bridge does not bind the expected source and transformed public tree")
    for field in ("lock_sha256", "index_digest"):
        if record.get(field) != expected[field]:
            fail(field + " mismatch")
    if installed(record.get("installed")) != installed(expected.get("installed")):
        fail("installed dependency set mismatch")
    per_platform = record.get("platform_digests")
    if (
        not isinstance(per_platform, dict) or set(per_platform) != PLATFORMS
        or any(not isinstance(v, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", v) for v in per_platform.values())
        or digest in per_platform.values() or len(set(per_platform.values())) != len(PLATFORMS)
    ):
        fail("per-platform digest evidence is missing or invalid")
    if record.get("smokes") != {platform: "success" for platform in PLATFORMS}:
        fail("platform smoke evidence is incomplete or failed")
    repository = expected.get("repository")
    if not isinstance(repository, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        fail("trusted run repository expectation is invalid")
    if not isinstance(run, dict):
        fail("trusted run is missing")
    if (
        type(record.get("run_id")) is not int or record["run_id"] <= 0
        or type(run.get("id")) is not int or run["id"] != record["run_id"]
        or run.get("conclusion") != "success"
        or run.get("event") not in {"push", "pull_request"}
        or run.get("head_sha") != expected["source_head"]
        or run.get("path") != ".github/workflows/ci.yml"
        or run.get("repository", {}).get("full_name") != repository
        or run.get("head_repository", {}).get("full_name") != repository
    ):
        fail("trusted run does not authenticate the expected producer")
    return digest


try:
    if sys.argv[1] == "--installed":
        receipt, observed = read(sys.argv[2]), read(sys.argv[3])
        if installed(receipt.get("installed")) != installed(observed):
            fail("installed dependency set mismatch")
    elif sys.argv[1] == "--public":
        import hashlib
        receipt, tree, actual = read(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
        wanted = {"format", "public_tree_sha256", "index_digest", "lock_sha256", "installed"}
        if not isinstance(receipt, dict) or set(receipt) != wanted:
            fail("public receipt is incomplete or contains private fields")
        if type(receipt.get("format")) is not int or receipt["format"] != 1:
            fail("public receipt format is invalid")
        for key in ("public_tree_sha256", "lock_sha256"):
            if not isinstance(receipt.get(key), str) or not re.fullmatch(r"[0-9a-f]{64}", receipt[key]):
                fail("public receipt hash is invalid")
        if not isinstance(receipt.get("index_digest"), str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", receipt["index_digest"]):
            fail("public index_digest is invalid")
        if receipt["public_tree_sha256"] != actual:
            fail("public tree digest mismatch")
        if receipt["lock_sha256"] != hashlib.sha256((tree / "requirements.lock").read_bytes()).hexdigest():
            fail("public lock_sha256 mismatch")
        installed(receipt["installed"])
        print(receipt["index_digest"])
    else:
        payload = read(sys.argv[1])
        run = read(sys.argv[2]) if len(sys.argv) == 3 else payload.get("trusted_run")
        print(verify(payload, run))
except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError):
    # Never echo an untrusted receipt, installed set, or authentication response.
    error = sys.exc_info()[1]
    if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError):
        print("image promotion refused: " + str(error), file=sys.stderr)
    else:
        print("image promotion refused: incomplete or malformed evidence", file=sys.stderr)
    sys.exit(1)
PY
}

capture_installed() {
  local reference="$1" output="$2"
  for arch in amd64 arm64; do
    echo "Verifying installed dependencies: ${reference} linux/${arch}" >&2
    docker run --rm --network none --read-only --cap-drop ALL \
      --security-opt no-new-privileges --platform "linux/${arch}" \
      --entrypoint /venv/bin/python "$reference" -c \
      'import importlib.metadata as m,json; print(json.dumps([{"name":d.metadata["Name"],"version":d.version} for d in m.distributions()]))' \
      > "$output/installed-${arch}.json"
  done
  python3 - "$output" > "$output/installed.json" <<'PYOBSERVED'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
print(json.dumps({f'linux/{arch}': json.loads((root / f'installed-{arch}.json').read_text()) for arch in ('amd64', 'arm64')}))
PYOBSERVED
}

capture_public_installed() {
  local reference="$1" output="$2"
  cat > "$output/read-metadata.py" <<'PYMETADATA'
import email.parser
import json
import sys
import tarfile

packages = []
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as archive:
    for count, member in enumerate(archive, 1):
        if count > 150000:
            raise SystemExit("image promotion refused: root filesystem entry limit exceeded")
        name = member.name.removeprefix("./").lstrip("/")
        parts = name.split("/")
        if ".." in parts:
            raise SystemExit("image promotion refused: invalid root filesystem path")
        if not (name.startswith("venv/lib/python") and "/site-packages/" in name
                and name.endswith(".dist-info/METADATA")):
            continue
        if not member.isfile() or member.size > 1024 * 1024:
            raise SystemExit("image promotion refused: invalid installed metadata")
        handle = archive.extractfile(member)
        metadata = email.parser.BytesParser().parsebytes(handle.read())
        packages.append({"name": metadata.get("Name"), "version": metadata.get("Version")})
print(json.dumps(packages))
PYMETADATA
  for arch in amd64 arm64; do
    echo "Verifying immutable filesystem dependencies: ${reference} linux/${arch}" >&2
    crane export --platform "linux/${arch}" "$reference" - \
      | python3 "$output/read-metadata.py" > "$output/installed-${arch}.json"
  done
  python3 - "$output" > "$output/installed.json" <<'PYOBSERVED'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
print(json.dumps({f'linux/{arch}': json.loads((root / f'installed-{arch}.json').read_text()) for arch in ('amd64', 'arm64')}))
PYOBSERVED
}

if [[ $# -lt 2 ]]; then
  echo 'usage: promote_image.sh verify CONTRACT [AUTHENTICATED_RUN_JSON] | copy CONTRACT SOURCE_REPOSITORY ARTIFACT_ID' >&2
  exit 2
fi
MODE="$1"
CONTRACT="$2"
case "$MODE" in
  verify)
    if [[ $# -gt 3 ]]; then exit 2; fi
    verify_contract "$CONTRACT" "${@:3}"
    ;;
  auth-config)
    AUTH_ALLOWED=false
    if [[ "${RELEASE_IMAGE_PROMOTE:-}" = true ]]; then AUTH_ALLOWED=true; fi
    if [[ "${IMAGE_PROMOTION_AUTHORIZED:-}" = true && "${GITHUB_REPOSITORY:-}" = swkstudios/unifi-fabric-mcp-server && "${GITHUB_ACTOR_ID:-}" = 278126443 ]]; then
      AUTH_ALLOWED=true
    fi
    if [[ $# != 2 || "$AUTH_ALLOWED" != true || -z "${IMAGE_REGISTRY_USER:-}" || -z "${IMAGE_REGISTRY_TOKEN:-}" ]]; then
      echo 'image promotion refused: registry authentication requires opt-in and configured identity' >&2
      exit 2
    fi
    AUTH_DIR="$2"
    umask 077
    mkdir -p "$AUTH_DIR/bin"
    chmod 700 "$AUTH_DIR" "$AUTH_DIR/bin"
    printf '%s\n' '{"credHelpers":{"ghcr.io":"image-env"}}' > "$AUTH_DIR/config.json"
    cat > "$AUTH_DIR/bin/docker-credential-image-env" <<'PYCREDENTIAL'
#!/usr/bin/env python3
import json
import os
import sys

if sys.argv[1:] != ["get"]:
    raise SystemExit(1)
if sys.stdin.readline().strip() not in {"ghcr.io", "https://ghcr.io"}:
    raise SystemExit(1)
user = os.environ.get("IMAGE_REGISTRY_USER")
secret = os.environ.get("IMAGE_REGISTRY_TOKEN")
if not user or not secret:
    raise SystemExit(1)
# This stdout is the credential-helper protocol's private pipe to the registry
# client. Neither value is persisted in a config file or command-line argument.
json.dump({"Username": user, "Secret": secret}, sys.stdout)
PYCREDENTIAL
    chmod 700 "$AUTH_DIR/bin/docker-credential-image-env"
    ;;
  public-verify)
    if [[ $# != 3 || "${GITHUB_REPOSITORY:-}" != swkstudios/unifi-fabric-mcp-server ]]; then
      echo 'image promotion refused: public verification requires the canonical public repository and tree' >&2
      exit 2
    fi
    PUBLIC_TREE="$3"
    PROOF_SCRIPT="${IMAGE_TREE_PROOF_SCRIPT:-$(dirname "$0")/public_tree_proof.py}"
    TREE_DIGEST="$(python3 "$PROOF_SCRIPT" digest "$PUBLIC_TREE")"
    DIGEST="$(verify_contract --public "$CONTRACT" "$PUBLIC_TREE" "$TREE_DIGEST")"
    IMAGE=ghcr.io/swkstudios/unifi-fabric-mcp-server
    STAGING="${IMAGE}:staging-${TREE_DIGEST}"
    if [[ "$(crane digest "$STAGING")" != "$DIGEST" ]]; then
      echo 'image promotion refused: staged index_digest mismatch' >&2
      exit 1
    fi
    REFERENCE="${IMAGE}@${DIGEST}"
    bash "$(dirname "$0")/check_image_platforms.sh" "$REFERENCE" linux/amd64 linux/arm64
    umask 077
    WORK_DIR="$(mktemp -d)"
    trap 'rm -rf -- "$WORK_DIR"' EXIT
    capture_public_installed "$REFERENCE" "$WORK_DIR"
    verify_contract --installed "$CONTRACT" "$WORK_DIR/installed.json"
    printf '%s\n' "$REFERENCE"
    ;;
  copy)
    if [[ $# != 4 || ! "$4" =~ ^[1-9][0-9]*$ || "${RELEASE_IMAGE_PROMOTE:-}" != true ]]; then
      echo 'image promotion refused: copy requires RELEASE_IMAGE_PROMOTE=true and a source repository' >&2
      exit 2
    fi
    # Validate the receipt before using its fields as an API path. The subsequent
    # fresh response replaces (rather than supplements) its claimed trusted_run.
    verify_contract "$CONTRACT" >/dev/null
    parsed_fields=$(python3 - "$CONTRACT" <<'PY'
import json, sys
payload = json.load(open(sys.argv[1]))
print(payload['expected']['repository'])
print(payload['evidence']['run_id'])
print(payload['expected']['public_tree_sha256'])
print(payload['expected']['source_head'])
PY
    )
    readarray -t fields <<< "$parsed_fields"
    if [[ "${#fields[@]}" -ne 4 ]]; then
      echo 'image promotion refused: incomplete receipt fields' >&2
      exit 1
    fi
    if [[ "${GITHUB_REPOSITORY:-}" != "${fields[0]}" ]]; then
      echo 'image promotion refused: source repository is not the executing repository' >&2
      exit 1
    fi
    SOURCE="$3"
    EXPECTED_SOURCE="ghcr.io/${fields[0],,}-candidate"
    if [[ "$SOURCE" != "$EXPECTED_SOURCE" ]]; then
      echo 'image promotion refused: unexpected candidate repository' >&2
      exit 1
    fi
    umask 077
    WORK_DIR="$(mktemp -d)"
    trap 'rm -rf -- "$WORK_DIR"' EXIT
    gh api "repos/${fields[0]}/actions/runs/${fields[1]}" > "$WORK_DIR/run.json"
    DIGEST="$(verify_contract "$CONTRACT" "$WORK_DIR/run.json")"
    gh api "repos/${fields[0]}/actions/artifacts/$4" > "$WORK_DIR/artifact.json"
    gh api "repos/${fields[0]}/actions/artifacts/$4/zip" > "$WORK_DIR/evidence.zip"
    python3 - "$CONTRACT" "$WORK_DIR/artifact.json" "$WORK_DIR/evidence.zip" "$4" <<'PYART'
import hashlib, json, sys, zipfile
from pathlib import Path
contract = json.loads(Path(sys.argv[1]).read_text())
metadata = json.loads(Path(sys.argv[2]).read_text())
archive = Path(sys.argv[3])
record = contract['evidence']
valid = (
    type(metadata.get('id')) is int and metadata['id'] == int(sys.argv[4])
    and metadata.get('name') == 'image-candidate-evidence'
    and metadata.get('expired') is False
    and metadata.get('workflow_run', {}).get('id') == record['run_id']
    and metadata.get('workflow_run', {}).get('head_sha') == record['bridge']['source_head']
    and archive.stat().st_size <= 4 * 1024 * 1024
    and metadata.get('digest') == 'sha256:' + hashlib.sha256(archive.read_bytes()).hexdigest()
)
if not valid:
    raise SystemExit('image promotion refused: authenticated artifact identity mismatch')
with zipfile.ZipFile(archive) as zipped:
    entries = zipped.infolist()
    if len(entries) != 1 or entries[0].filename != 'image-evidence.json' or entries[0].file_size > 4 * 1024 * 1024:
        raise SystemExit('image promotion refused: invalid evidence archive')
    if json.loads(zipped.read(entries[0])) != record:
        raise SystemExit('image promotion refused: evidence differs from authenticated artifact')
PYART
    : "${PUBLIC_IMAGE_TREE:?a separately transformed public tree is required}"
    : "${IMAGE_TREE_PROOF_SCRIPT:?the existing public_tree_proof.py script is required}"
    : "${IMAGE_SOURCE_ROOT:?the source checkout is required}"
    : "${IMAGE_BRIDGE_OUT:?a private bridge receipt path is required}"
    TREE_DIGEST="$(python3 "$IMAGE_TREE_PROOF_SCRIPT" digest "$PUBLIC_IMAGE_TREE")"
    RELEASE_HEAD="$(git -C "$IMAGE_SOURCE_ROOT" rev-parse HEAD)"
    RELEASE_TREE="$(git -C "$IMAGE_SOURCE_ROOT" rev-parse 'HEAD^{tree}')"
    if [[ "$RELEASE_HEAD" != "${GITHUB_SHA:-}" ]]; then
      echo 'image promotion refused: release source head mismatch' >&2
      exit 1
    fi
    CANDIDATE_TREE="$(git -C "$IMAGE_SOURCE_ROOT" rev-parse "${fields[3]}^{tree}")"
    # Squash merges may change ancestry while retaining the exact reviewed source tree.
    if ! git -C "$IMAGE_SOURCE_ROOT" merge-base --is-ancestor "${fields[3]}" "$RELEASE_HEAD" && [[ "$CANDIDATE_TREE" != "$RELEASE_TREE" ]]; then
      echo 'image promotion refused: candidate is not an ancestor of the release head' >&2
      exit 1
    fi
    CANDIDATE_POLICY="$(git -C "$IMAGE_SOURCE_ROOT" rev-parse "${fields[3]}:.github/workflows/ci.yml")"
    RELEASE_POLICY="$(git -C "$IMAGE_SOURCE_ROOT" rev-parse "$RELEASE_HEAD:.github/workflows/ci.yml")"
    if [[ "$CANDIDATE_POLICY" != "$RELEASE_POLICY" ]]; then
      echo 'image promotion refused: producer workflow changed since the candidate' >&2
      exit 1
    fi
    git -C "$IMAGE_SOURCE_ROOT" show "${fields[3]}:scripts/public_release_transform.sh" > "$WORK_DIR/candidate-transform.sh"
    python3 - "$CONTRACT" "$PUBLIC_IMAGE_TREE" "$TREE_DIGEST" "$RELEASE_HEAD" "$RELEASE_TREE" "$CANDIDATE_TREE" "$IMAGE_BRIDGE_OUT" "$WORK_DIR/bridge.json" "$WORK_DIR/candidate-transform.sh" <<'PYBRIDGE'
import hashlib, json, sys
from pathlib import Path
payload = json.loads(Path(sys.argv[1]).read_text())
expected = payload['expected']
tree, out = Path(sys.argv[2]).resolve(), Path(sys.argv[7]).resolve()
if out == tree or tree in out.parents:
    raise SystemExit('image promotion refused: private bridge cannot enter the public tree')
if expected['public_tree_sha256'] != sys.argv[3] or expected['source_tree'] != sys.argv[6]:
    raise SystemExit('image promotion refused: source/public tree bridge mismatch')
if hashlib.sha256((tree / 'requirements.lock').read_bytes()).hexdigest() != expected['lock_sha256']:
    raise SystemExit('image promotion refused: transformed lock_sha256 mismatch')
if hashlib.sha256(Path(sys.argv[9]).read_bytes()).hexdigest() != expected['transform_sha256']:
    raise SystemExit('image promotion refused: candidate transform identity mismatch')
bridge = {
    'release_head': sys.argv[4], 'release_source_tree': sys.argv[5],
    'public_tree_sha256': sys.argv[3], 'candidate_source_head': expected['source_head'],
    'candidate_source_tree': sys.argv[6], 'index_digest': expected['index_digest'],
    'lock_sha256': expected['lock_sha256'], 'installed': payload['evidence']['installed'],
}
# The path is private workflow output. It is never copied into the public context.
Path(sys.argv[8]).write_text(json.dumps(bridge, sort_keys=True) + "\n")
PYBRIDGE
    REFERENCE="${SOURCE}@${DIGEST}"
    if [[ "$(crane digest "$REFERENCE")" != "$DIGEST" ]]; then
      echo 'image promotion refused: source index digest mismatch' >&2
      exit 1
    fi
    bash "$(dirname "$0")/check_image_platforms.sh" "$REFERENCE" linux/amd64 linux/arm64
    capture_installed "$REFERENCE" "$WORK_DIR"
    python3 - "$CONTRACT" "$WORK_DIR" > "$WORK_DIR/observed-contract.json" <<'PYINSTALLED'
import json, sys
from pathlib import Path
payload = json.loads(Path(sys.argv[1]).read_text())
observed = json.loads((Path(sys.argv[2]) / 'installed.json').read_text())
payload['expected']['installed'] = observed
print(json.dumps(payload))
PYINSTALLED
    verify_contract "$WORK_DIR/observed-contract.json" "$WORK_DIR/run.json" >/dev/null
    DESTINATION="ghcr.io/swkstudios/unifi-fabric-mcp-server:staging-${fields[2]}"
    crane copy "$REFERENCE" "$DESTINATION"
    if [[ "$(crane digest "$DESTINATION")" != "$DIGEST" ]]; then
      echo 'image promotion refused: destination index digest mismatch' >&2
      exit 1
    fi
    mv -- "$WORK_DIR/bridge.json" "$IMAGE_BRIDGE_OUT"
    printf '%s@%s\n' "${DESTINATION%:*}" "$DIGEST"
    ;;
  *) echo 'image promotion refused: unknown operation' >&2; exit 2 ;;
esac
