#!/usr/bin/env bash
# Supply-chain guard for the build: fails when a CI action is not pinned to a
# full commit SHA, when the Gradle wrapper has no distribution checksum, or when
# dependency verification metadata or the buildSrc dependency lock is missing.
# Usage: tools/check-supply-chain.sh [repo-root]
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
fail=0

# Workflows plus every local composite action they reach.
shopt -s nullglob
files=("$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml)
seen=" "
i=0
while ((i < ${#files[@]})); do
  wf="${files[i]}"
  i=$((i + 1))
  name="${wf#"$root"/}"
  # Parse the YAML so comments, quoting and flow style cannot hide a ref.
  # A missing or failing yq must fail the check, not list no refs.
  if ! refs="$(yq '.. | select(tag == "!!map" and has("uses")) | .uses' "$wf")"; then
    echo "cannot parse $name with yq"
    fail=1
    continue
  fi
  while IFS= read -r ref; do
    [[ -z "$ref" || "$ref" == "null" ]] && continue
    if [[ "$ref" == ./* ]]; then
      local_path="$root/${ref#./}"
      # A reusable workflow is scanned above; an action is its action file.
      [[ "$ref" == ./.github/workflows/* && -f "$local_path" ]] && continue
      action=""
      for candidate in "$local_path/action.yml" "$local_path/action.yaml"; do
        [[ -f "$candidate" ]] && action="$candidate"
      done
      if [[ -z "$action" ]]; then
        echo "no action file for $ref in $name"
        fail=1
      elif [[ "$seen" != *" $action "* ]]; then
        seen="$seen$action "
        files+=("$action")
      fi
      continue
    fi
    if ! [[ "$ref" =~ ^[^@[:space:]]+@[0-9a-f]{40}$ ]]; then
      echo "unpinned action in $name: $ref"
      fail=1
    fi
  done <<<"$refs"
done

props="$root/gradle/wrapper/gradle-wrapper.properties"
if ! grep -Eq '^distributionSha256Sum=[0-9a-f]{64}$' "$props"; then
  echo "gradle-wrapper.properties has no distributionSha256Sum"
  fail=1
fi

meta="$root/gradle/verification-metadata.xml"
if ! [[ -f "$meta" ]] || ! grep -q '<verify-metadata>true</verify-metadata>' "$meta"; then
  echo "gradle/verification-metadata.xml is missing or does not verify metadata"
  fail=1
fi

if ! [[ -f "$root/buildSrc/gradle.lockfile" ]]; then
  echo "buildSrc/gradle.lockfile is missing"
  fail=1
fi

if [[ "$fail" -ne 0 ]]; then
  echo "supply-chain check FAILED"
  exit 1
fi
echo "supply-chain check passed"
