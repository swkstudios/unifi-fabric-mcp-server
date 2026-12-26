#!/usr/bin/env bash
# Static pre-push check (docs/AI-CHANGES.md, "Local pre-push check"). Runs no pytest.
#
#   scripts/pre_push.sh            build generated files, lane gate on changed tools modules,
#                            then regen_docs --check
#
# .venv is built from requirements.lock with this checkout editable (--no-deps).
# PINNED_VENV=<path>: take the dependencies from that environment of requirements.lock
# instead of installing them. PRE_PUSH_BASE: base ref when scripts/lane_gate.py is present (default origin/dev).
# PRE_PUSH_PYTHON: the interpreter that creates .venv (default python3.12).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
root="$PWD"
venv="$root/.venv"
python="$venv/bin/python"
base_venv="${PINNED_VENV:-}"
stamp="$(git hash-object requirements.lock) $base_venv"

if [ "$(cat "$venv/.pre-push-stamp" 2>/dev/null)" != "$stamp" ] || [ ! -x "$venv/bin/unifi-fabric-mcp" ]; then
  if [ -n "$base_venv" ]; then
    "$base_venv/bin/python" -m venv --clear "$venv"
    site="$("$python" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
    "$base_venv/bin/python" -c 'import sysconfig; print(sysconfig.get_path("purelib"))' > "$site/_pinned.pth"
  else
    "${PRE_PUSH_PYTHON:-python3.12}" -m venv --clear "$venv"
    "$python" -m pip install -q --require-hashes -r requirements.lock
  fi
  "$python" -m pip install -q --no-deps --no-build-isolation -e .
  echo "$stamp" > "$venv/.pre-push-stamp"
fi
export PATH="$venv/bin:${base_venv:+$base_venv/bin:}$PATH"

# The generated files are untracked: build them from the current source before any check.
"$python" scripts/regen_docs.py --build

status=0
if [ -f scripts/lane_gate.py ]; then
  base="${PRE_PUSH_BASE:-origin/dev}"
  changed="$({ git diff --name-only "$base...HEAD"; git diff --name-only HEAD; } | sort -u)"
  modules="$(sed -En -e '/\/__init__\.py$/d' \
    -e '/^src\/unifi_fabric\/(families\/[a-z_]*|shared_shapes)\/[A-Za-z0-9_]*\.py$/p' <<< "$changed")"
  for module in $modules; do
    [ -f "$module" ] || continue
    "$python" scripts/lane_gate.py --base "$base" --module "$module" || status=1
  done
fi
"$python" scripts/regen_docs.py --check || status=1
exit "$status"
