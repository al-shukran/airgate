#!/usr/bin/env bash
# Supply-chain guard for the build: fails when a CI action is not pinned to a
# full commit SHA, when the Gradle wrapper has no distribution checksum, or when
# dependency verification metadata or the buildSrc dependency lock is missing.
# Usage: tools/check-supply-chain.sh [repo-root]
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
fail=0

for wf in "$root"/.github/workflows/*.yml; do
  # Parse the YAML so comments, quoting and flow style cannot hide a ref.
  while IFS= read -r ref; do
    [[ -z "$ref" || "$ref" == "null" ]] && continue
    [[ "$ref" == ./* ]] && continue
    if ! [[ "$ref" =~ ^[^@[:space:]]+@[0-9a-f]{40}$ ]]; then
      echo "unpinned action in ${wf##*/}: $ref"
      fail=1
    fi
  done < <(yq '.. | select(tag == "!!map" and has("uses")) | .uses' "$wf")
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
