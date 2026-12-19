"""Fail-closed contract for image reuse across the public-tree boundary."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which("bash")


def verifier():
    import json
    import subprocess
    import tempfile

    path = ROOT / "scripts/promote_image.sh"
    assert path.is_file(), "image promotion verifier is missing"

    def verify(record, *, expected, trusted_run):
        with tempfile.TemporaryDirectory() as directory:
            contract = Path(directory) / "contract.json"
            contract.write_text(
                json.dumps({"evidence": record, "expected": expected, "trusted_run": trusted_run})
            )
            result = subprocess.run(  # noqa: S603 - checked-in script and controlled fixture arguments
                [BASH, str(path), "verify", str(contract)],
                capture_output=True,
                text=True,
                check=False,
            )
        if result.returncode:
            raise ValueError(result.stderr)
        return result.stdout.strip()

    return verify


@pytest.fixture
def identity():
    dependencies = {
        "linux/amd64": [{"name": "example", "version": "1.0"}],
        "linux/arm64": [{"name": "example", "version": "1.0"}],
    }
    expected = {
        "repository": "example/project",
        "source_head": "a" * 40,
        "source_tree": "b" * 40,
        "public_tree_sha256": "c" * 64,
        "transform_sha256": "d" * 64,
        "lock_sha256": "e" * 64,
        "index_digest": "sha256:" + "f" * 64,
        "installed": dependencies,
    }
    record = {
        "format": 1,
        "build_context": "transformed-public-tree",
        "bridge": {
            key: expected[key]
            for key in ("source_head", "source_tree", "public_tree_sha256", "transform_sha256")
        },
        "lock_sha256": expected["lock_sha256"],
        "index_digest": expected["index_digest"],
        "installed": copy.deepcopy(dependencies),
        "platform_digests": {
            "linux/amd64": "sha256:" + "1" * 64,
            "linux/arm64": "sha256:" + "2" * 64,
        },
        "smokes": {"linux/amd64": "success", "linux/arm64": "success"},
        "run_id": 123,
    }
    run = {
        "id": 123,
        "conclusion": "success",
        "event": "push",
        "head_sha": expected["source_head"],
        "repository": {"full_name": expected["repository"]},
        "head_repository": {"full_name": expected["repository"]},
        "path": ".github/workflows/ci.yml",
    }
    return record, expected, run


def test_accepts_complete_exact_identity(identity):
    record, expected, run = identity
    assert verifier()(record, expected=expected, trusted_run=run) == expected["index_digest"]


@pytest.mark.parametrize(
    "field", ["source_head", "source_tree", "public_tree_sha256", "transform_sha256"]
)
def test_refuses_bridge_mismatch(identity, field):
    record, expected, run = identity
    record["bridge"][field] = "0" * len(record["bridge"][field])
    with pytest.raises(ValueError, match="bridge"):
        verifier()(record, expected=expected, trusted_run=run)


@pytest.mark.parametrize("field", ["lock_sha256", "index_digest"])
def test_refuses_identity_mismatch(identity, field):
    record, expected, run = identity
    record[field] = "0" * len(record[field])
    with pytest.raises(ValueError, match=field):
        verifier()(record, expected=expected, trusted_run=run)


@pytest.mark.parametrize(
    "field",
    ["bridge", "installed", "smokes", "run_id", "lock_sha256", "index_digest", "platform_digests"],
)
def test_refuses_incomplete_evidence(identity, field):
    record, expected, run = identity
    del record[field]
    with pytest.raises(ValueError):
        verifier()(record, expected=expected, trusted_run=run)


@pytest.mark.parametrize(
    "digests",
    [
        {"linux/amd64": "sha256:" + "1" * 64},
        {"linux/amd64": "sha256:bad", "linux/arm64": "sha256:" + "2" * 64},
        {"linux/amd64": "sha256:" + "1" * 64, "linux/arm64": "sha256:" + "1" * 64},
        {"linux/amd64": "sha256:" + "f" * 64, "linux/arm64": "sha256:" + "2" * 64},
        {"linux/amd64": "sha256:" + "1" * 64, "linux/arm64": "sha256:" + "2" * 64, "x": 1},
    ],
)
def test_refuses_invalid_per_platform_digests(identity, digests):
    record, expected, run = identity
    record["platform_digests"] = digests
    with pytest.raises(ValueError, match="per-platform"):
        verifier()(record, expected=expected, trusted_run=run)


@pytest.mark.parametrize(
    "change",
    [
        {"conclusion": "failure"},
        {"conclusion": None},
        {"event": "pull_request_target"},
        {"head_sha": "0" * 40},
        {"head_repository": {"full_name": "other/project"}},
        {"repository": {"full_name": "other/project"}},
        {"path": ".github/workflows/untrusted.yml"},
        {"id": 456},
    ],
)
def test_refuses_untrusted_evidence(identity, change):
    record, expected, run = identity
    run.update(change)
    with pytest.raises(ValueError, match="trusted run"):
        verifier()(record, expected=expected, trusted_run=run)


def test_refuses_tree_label_only(identity):
    record, expected, run = identity
    record = {"public_tree_sha256": expected["public_tree_sha256"]}
    with pytest.raises(ValueError):
        verifier()(record, expected=expected, trusted_run=run)


def test_refuses_private_tree_image(identity):
    record, expected, run = identity
    record["build_context"] = "private-tree"
    with pytest.raises(ValueError, match="context"):
        verifier()(record, expected=expected, trusted_run=run)


@pytest.mark.parametrize("platform", ["linux/amd64", "linux/arm64"])
def test_refuses_dependency_mismatch(identity, platform):
    record, expected, run = identity
    record["installed"][platform][0]["version"] = "2.0"
    with pytest.raises(ValueError, match="installed"):
        verifier()(record, expected=expected, trusted_run=run)


@pytest.mark.parametrize("platform", ["linux/amd64", "linux/arm64"])
def test_refuses_missing_platform_smoke(identity, platform):
    record, expected, run = identity
    del record["smokes"][platform]
    with pytest.raises(ValueError, match="smoke"):
        verifier()(record, expected=expected, trusted_run=run)


def test_copy_disabled_by_default(tmp_path, identity):
    import json
    import os
    import subprocess

    record, expected, run = identity
    contract = tmp_path / "contract.json"
    contract.write_text(json.dumps({"evidence": record, "expected": expected, "trusted_run": run}))
    result = subprocess.run(  # noqa: S603 - checked-in script and controlled fixture arguments
        [BASH, str(ROOT / "scripts/promote_image.sh"), "copy", str(contract), "ignored"],
        env={key: value for key, value in os.environ.items() if key != "RELEASE_IMAGE_PROMOTE"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "RELEASE_IMAGE_PROMOTE=true" in result.stderr


@pytest.mark.parametrize(("status", "rows", "expected_status"), [(7, 2, 7), (0, 0, 1)])
def test_copy_stops_before_api_on_invalid_receipt_projection(
    tmp_path, status, rows, expected_status
):
    import os
    import subprocess

    projection = ["example/project", "123"][:rows]
    python = tmp_path / "python3"
    python.write_text(
        "#!/bin/sh\n"
        "if grep '^def verify(' >/dev/null; then exit 0; fi\n"
        + "".join(f"echo {field}\n" for field in projection)
        + f"exit {status}\n"
    )
    gh = tmp_path / "gh"
    gh.write_text('#!/bin/sh\ntouch "$API_MARKER"\nexit 9\n')
    for executable in (python, gh):
        executable.chmod(0o755)
    marker = tmp_path / "api-called"
    result = subprocess.run(  # noqa: S603 - real script with offline stand-ins
        [
            BASH,
            str(ROOT / "scripts/promote_image.sh"),
            "copy",
            str(tmp_path / "receipt.json"),
            "ghcr.io/example/project-candidate",
            "99",
        ],
        env={
            **os.environ,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "RELEASE_IMAGE_PROMOTE": "true",
            "GITHUB_REPOSITORY": "example/project",
            "API_MARKER": str(marker),
            "TMPDIR": str(tmp_path),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert not marker.exists()
    assert result.returncode == expected_status, result.stdout + result.stderr
    if status == 0:
        assert "incomplete receipt fields" in result.stderr


@pytest.mark.parametrize(
    "failure", [None, "tree", "lock", "index", "installed", "platforms", "private_fields"]
)
def test_public_receipt_rechecked_before_release_tags(tmp_path, identity, failure):
    import hashlib
    import io
    import json
    import os
    import subprocess
    import sys
    import tarfile

    _, expected, _ = identity
    public = tmp_path / "public"
    public.mkdir()
    (public / "README.md").write_text("Public documentation\n")
    lock = public / "requirements.lock"
    lock.write_text("example==1.0\n")
    tree = subprocess.check_output(  # noqa: S603 - existing helper on fixture tree
        [sys.executable, str(ROOT / "scripts/public_tree_proof.py"), "digest", str(public)],
        text=True,
    ).strip()
    receipt = {
        "format": 1,
        "public_tree_sha256": tree,
        "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
        "index_digest": expected["index_digest"],
        "installed": expected["installed"],
    }
    if failure == "tree":
        receipt["public_tree_sha256"] = "0" * 64
    if failure == "lock":
        receipt["lock_sha256"] = "0" * 64
    if failure == "private_fields":
        receipt["source_head"] = "PRIVATE-CANARY-NOT-FOR-PUBLICATION"
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(receipt))
    rootfs = tmp_path / "rootfs.tar"
    metadata = (
        "Name: example\nVersion: " + ("2.0" if failure == "installed" else "1.0") + "\n"
    ).encode()
    with tarfile.open(rootfs, "w") as archive:
        entry = tarfile.TarInfo("venv/lib/python3.12/site-packages/example-1.0.dist-info/METADATA")
        entry.size = len(metadata)
        archive.addfile(entry, io.BytesIO(metadata))
    commands = {
        "crane": (
            "#!/bin/sh\n"
            'if [ "$1" = export ]; then cat "$ROOTFS"; exit 0; fi\n'
            'if [ "$FAILURE" = index ]; then echo sha256:0000; else echo "$DIGEST"; fi\n'
        ),
        "docker": """#!/bin/sh
case "$*" in
  run*)
    if [ "$FAILURE" = installed ]; then version=2.0; else version=1.0; fi
    printf '[{"name":"example","version":"%s"}]\n' "$version" ;;
  *MediaType*) echo application/vnd.oci.image.index.v1+json ;;
  *range*) echo linux/amd64; if [ "$FAILURE" != platforms ]; then echo linux/arm64; fi ;;
  *) echo index ;;
esac
""",
    }
    for name, content in commands.items():
        executable = tmp_path / name
        executable.write_text(content)
        executable.chmod(0o755)
    result = subprocess.run(  # noqa: S603 - checked-in helper with fixture tool stubs
        [BASH, str(ROOT / "scripts/promote_image.sh"), "public-verify", str(path), str(public)],
        env={
            **os.environ,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "GITHUB_REPOSITORY": "swkstudios/unifi-fabric-mcp-server",
            "DIGEST": expected["index_digest"],
            "ROOTFS": str(rootfs),
            "FAILURE": failure or "",
            "TMPDIR": str(tmp_path),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    if failure is None:
        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines()[-1] == (
            "ghcr.io/swkstudios/unifi-fabric-mcp-server@" + expected["index_digest"]
        )
    else:
        assert result.returncode != 0
        messages = {
            "tree": "public tree digest",
            "lock": "lock_sha256",
            "index": "index_digest",
            "installed": "installed",
            "platforms": "lists",
            "private_fields": "private fields",
        }
        assert messages[failure] in result.stderr + result.stdout
    assert "PRIVATE-CANARY-NOT-FOR-PUBLICATION" not in result.stderr + result.stdout


def test_registry_auth_uses_private_pipe_not_token_files(tmp_path):
    import json
    import os
    import subprocess

    directory = tmp_path / "auth"
    token = "fixture-only-credential-value"
    env = {
        **os.environ,
        "RELEASE_IMAGE_PROMOTE": "true",
        "IMAGE_REGISTRY_USER": "fixture-user",
        "IMAGE_REGISTRY_TOKEN": token,
    }
    result = subprocess.run(  # noqa: S603 - checked-in helper, synthetic credential
        [BASH, str(ROOT / "scripts/promote_image.sh"), "auth-config", str(directory)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stdout
    assert token not in result.stderr
    assert json.loads((directory / "config.json").read_text()) == {
        "credHelpers": {"ghcr.io": "image-env"}
    }
    for path in directory.rglob("*"):
        if path.is_file():
            assert token not in path.read_text()
    helper = directory / "bin/docker-credential-image-env"
    response = subprocess.run(  # noqa: S603 - fixture credential helper private pipe
        [str(helper), "get"],
        input="ghcr.io\n",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert response.returncode == 0
    assert json.loads(response.stdout) == {"Username": "fixture-user", "Secret": token}
    denied = subprocess.run(  # noqa: S603 - rejects any other registry
        [str(helper), "get"],
        input="other.invalid\n",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert denied.returncode != 0
    assert not denied.stdout


def test_auth_config_disabled_without_flag_or_credential(tmp_path):
    import os
    import subprocess

    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"RELEASE_IMAGE_PROMOTE", "IMAGE_REGISTRY_TOKEN"}
    }
    for flag in ("", "true"):
        result = subprocess.run(  # noqa: S603 - controlled environment and fixture path
            [BASH, str(ROOT / "scripts/promote_image.sh"), "auth-config", str(tmp_path / "auth")],
            env={**env, "RELEASE_IMAGE_PROMOTE": flag},
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode != 0
        assert not (tmp_path / "auth").exists()


@pytest.mark.parametrize(
    "repository,actor,authorized,accepted",
    [
        ("swkstudios/unifi-fabric-mcp-server", "278126443", "true", True),
        ("swkstudios/unifi-fabric-mcp-server", "1002", "true", False),
        ("example/project", "278126443", "true", False),
        ("swkstudios/unifi-fabric-mcp-server", "41898282", "true", False),
        ("swkstudios/unifi-fabric-mcp-server", "278126443", "", False),
    ],
)
def test_public_credential_pipe_needs_receipt_authorization(
    tmp_path, repository, actor, authorized, accepted
):
    import os
    import subprocess

    env = {key: value for key, value in os.environ.items() if key != "RELEASE_IMAGE_PROMOTE"}
    env.update(
        GITHUB_REPOSITORY=repository,
        GITHUB_ACTOR_ID=actor,
        IMAGE_PROMOTION_AUTHORIZED=authorized,
        IMAGE_REGISTRY_USER="fixture-user",
        IMAGE_REGISTRY_TOKEN="fixture-only-credential-value",
    )
    result = subprocess.run(  # noqa: S603 - checked-in helper and synthetic identity
        [BASH, str(ROOT / "scripts/promote_image.sh"), "auth-config", str(tmp_path / "auth")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == (0 if accepted else 2), result.stderr
    assert (tmp_path / "auth/config.json").exists() is accepted
    assert not result.stdout
