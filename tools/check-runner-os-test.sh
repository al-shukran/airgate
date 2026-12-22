#!/usr/bin/env bash
# Regression test for check-runner-os.sh: the real tree passes. Each copy with a macOS runner, in runs-on, in a matrix
# or in a reusable workflow, fails. A comment or a run body that names macOS passes.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
check="$here/check-runner-os.sh"

"$check" "$here/.." >/dev/null

# expect NAME fail|pass reads one workflow on stdin, makes it the only workflow of a fresh tree, and checks the verdict.
expect() {
  local name="$1" want="$2" dir status=0
  dir="$(mktemp -d)"
  mkdir -p "$dir/.github/workflows"
  cat >"$dir/.github/workflows/ci.yml"
  "$check" "$dir" >/dev/null 2>&1 || status=$?
  rm -rf "$dir"
  if [[ "$want" == fail && "$status" -eq 0 ]]; then
    echo "FAIL: $name was not detected"
    exit 1
  fi
  if [[ "$want" == pass && "$status" -ne 0 ]]; then
    echo "FAIL: $name was flagged"
    exit 1
  fi
}

expect "runs-on macos-latest" fail <<'YAML'
on:
  pull_request:
jobs:
  build:
    runs-on: macos-latest
YAML

expect "matrix runner macos-15" fail <<'YAML'
on:
  push:
    branches: [master]
jobs:
  build:
    strategy:
      matrix:
        include:
          - runner: ubuntu-latest
          - runner: macos-15
    runs-on: ${{ matrix.runner }}
YAML

expect "reusable workflow with macos-15" fail <<'YAML'
on:
  workflow_call:
jobs:
  build:
    runs-on: macos-15
YAML

expect "macOS only in a comment or a run body" pass <<'YAML'
on:
  pull_request:
jobs:
  build:
    # runs-on: macos-latest was tried and dropped
    runs-on: ubuntu-latest  # not macos-latest
    steps:
      - run: echo "macos-latest"
YAML

echo "runner OS regression test passed"
