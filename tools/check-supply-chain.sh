#!/usr/bin/env bash
# Supply-chain guard for the build: fails when a CI action is not pinned to a
# full commit SHA, when the Gradle wrapper has no distribution checksum, or when
# dependency verification metadata or the buildSrc dependency lock is missing or
# repeats a component, when a workflow runs sdkmanager itself instead of tools/install-sdk-packages.sh or boots an
# emulator without verifying the packages first, or when the Robolectric jars are not test inputs.
# Usage: tools/check-supply-chain.sh [repo-root]
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
fail=0

shopt -s nullglob
workflows=("$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml
  "$root"/.github/actions/*/action.yml "$root"/.github/actions/*/action.yaml)
# The emulator action installs packages with sdkmanager and then boots; this must run in between.
emulator_check='rm -rf "$ANDROID_HOME/build-tools/37.0.0" "$ANDROID_HOME/platforms/android-35" && tools/install-sdk-packages.sh --check "platforms;android-37.0" "build-tools;36.0.0" platform-tools emulator "system-images;android-35;default;x86_64" || kill -9 "$PPID"'

for wf in "${workflows[@]}"; do
  # Parse the YAML so comments, quoting and flow style cannot hide a ref.
  while IFS= read -r ref; do
    [[ -z "$ref" || "$ref" == "null" ]] && continue
    [[ "$ref" == ./* ]] && continue
    if ! [[ "$ref" =~ ^[^@[:space:]]+@[0-9a-f]{40}$ ]]; then
      echo "unpinned action in ${wf##*/}: $ref"
      fail=1
    fi
  done < <(yq '.. | select(tag == "!!map" and has("uses")) | .uses' "$wf")

  # Every string value, not only run: action inputs, env and matrix values reach a shell too.
  if ! values="$(yq '.. | select(tag == "!!str")' "$wf")"; then
    echo "cannot parse ${wf##*/}"
    fail=1
  elif grep -v '^[[:space:]]*#' <<<"$values" | grep -q sdkmanager; then
    echo "${wf##*/} runs sdkmanager directly; use tools/install-sdk-packages.sh"
    fail=1
  fi

  while IFS= read -r script; do
    if [[ -n "$script" && "$script" != "$emulator_check" ]]; then
      echo "${wf##*/}: emulator action does not verify the SDK packages before boot"
      fail=1
    fi
  done < <(yq '.. | select(tag == "!!map" and has("uses")) | select(.uses == "*android-emulator-runner@*") |
    .with."pre-emulator-launch-script" // "missing"' "$wf")
done

build="$root/app/build.gradle.kts"
if ! grep -Fq 'inputs.files(robolectricRuntime)' "$build"; then
  echo "app/build.gradle.kts: the Robolectric runtime jars are not Test task inputs"
  fail=1
fi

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

# Gradle merges a repeated component and accepts either checksum, so a stale entry stays trusted.
if [[ -f "$meta" ]] && grep -o '<component [^>]*>' "$meta" | sort | uniq -d | grep .; then
  echo "gradle/verification-metadata.xml lists a component twice"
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
