#!/usr/bin/env bash
# Fails when a workflow runs a job on a macOS runner: a runs-on value, or any matrix value (matrix entries included),
# that names macos in any case. No workflow is exempt. yq parses the YAML, so comments never count.
# Usage: tools/check-runner-os.sh [repo-root]
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
# Each label is the word macos, optionally with a dash part, and not part of a longer word such as clio-macos-arm64.
# shellcheck disable=SC2016 # single quotes on purpose: the jq program is not shell text
program='[(.jobs // {}) | .[] | ((."runs-on" // empty), (.strategy.matrix // empty)) | .. | strings
  | select(test("(^|[^A-Za-z0-9_.-])macos(-[A-Za-z0-9_.-]+)?($|[^A-Za-z0-9_.-])"; "i"))] | unique | .[]'
shopt -s nullglob
files=("$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml)
if [[ "${#files[@]}" -eq 0 ]]; then
  echo "no workflow under $root/.github/workflows"
  exit 1
fi
fail=0
for wf in "${files[@]}"; do
  name="${wf#"$root"/}"
  if ! labels="$(yq -o=json '.' "$wf" | jq -r "$program")"; then
    echo "cannot read $name with yq and jq"
    fail=1
    continue
  fi
  while IFS= read -r label; do
    [[ -n "$label" ]] || continue
    echo "$name: macOS runner: $label"
    fail=1
  done <<<"$labels"
done
if [[ "$fail" -ne 0 ]]; then
  echo "runner OS check FAILED"
  exit 1
fi
echo "runner OS check passed"
