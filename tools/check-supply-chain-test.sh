#!/usr/bin/env bash
# Regression test for check-supply-chain.sh: the real tree passes, and each
# weakened copy (tag-pinned action, missing wrapper checksum, missing
# verification metadata, missing buildSrc lock) fails.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
check="$here/check-supply-chain.sh"

"$check" "$root" >/dev/null

copy() {
  local dir
  dir="$(mktemp -d)"
  mkdir -p "$dir/.github/workflows" "$dir/gradle/wrapper" "$dir/buildSrc" "$dir/app"
  cp "$root/app/build.gradle.kts" "$dir/app/"
  cp "$root"/.github/workflows/*.yml "$dir/.github/workflows/"
  cp "$root/gradle/wrapper/gradle-wrapper.properties" "$dir/gradle/wrapper/"
  cp "$root/gradle/verification-metadata.xml" "$dir/gradle/"
  cp "$root/buildSrc/gradle.lockfile" "$dir/buildSrc/"
  echo "$dir"
}

expect_fail() {
  local name="$1" dir="$2"
  if "$check" "$dir" >/dev/null 2>&1; then
    echo "FAIL: $name was not detected"
    exit 1
  fi
  rm -rf "$dir"
}

d="$(copy)"; sed -i.bak 's#actions/checkout@[0-9a-f]\{40\}#actions/checkout@v6#' "$d/.github/workflows/ci.yml"; expect_fail "tag-pinned action" "$d"
d="$(copy)"; sed -i.bak "s#actions/checkout@[0-9a-f]\{40\}.*#'actions/checkout@v6' \# $(printf '0%.0s' {1..40})#" "$d/.github/workflows/ci.yml"; expect_fail "tag-pinned action behind a SHA-looking comment" "$d"
d="$(copy)"; sed -i.bak 's#tools/install-sdk-packages.sh "platforms#sdkmanager --install "platforms#' "$d/.github/workflows/ci.yml"; expect_fail "sdkmanager run directly" "$d"
d="$(copy)"; sed -i.bak '/distributionSha256Sum/d' "$d/gradle/wrapper/gradle-wrapper.properties"; expect_fail "missing wrapper checksum" "$d"
d="$(copy)"; rm "$d/gradle/verification-metadata.xml"; expect_fail "missing verification metadata" "$d"
d="$(copy)"; rm "$d/buildSrc/gradle.lockfile"; expect_fail "missing buildSrc lock" "$d"
d="$(copy)"; printf 'jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v6\n' >"$d/.github/workflows/extra.yaml"; expect_fail "tag-pinned action in a .yaml workflow" "$d"

# A workflow calling a local composite action that calls another one.
local_actions() {
  local dir
  dir="$(copy)"
  mkdir -p "$dir/.github/actions/outer" "$dir/.github/actions/inner"
  printf 'jobs:\n  a:\n    steps:\n      - uses: ./.github/actions/outer\n' >"$dir/.github/workflows/extra.yml"
  printf 'runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/inner\n' >"$dir/.github/actions/outer/action.yml"
  printf 'runs:\n  using: composite\n  steps:\n    - uses: %s\n' "$1" >"$dir/.github/actions/inner/action.yaml"
  echo "$dir"
}

d="$(local_actions "actions/checkout@$(printf '0%.0s' {1..40})")"; "$check" "$d" >/dev/null || { echo "FAIL: pinned local actions rejected"; exit 1; }; rm -rf "$d"
d="$(local_actions actions/checkout@v6)"; expect_fail "tag-pinned action inside a local action" "$d"
d="$(local_actions ./.github/actions/absent)"; expect_fail "local action without an action file" "$d"

d="$(copy)"; mkdir "$d/bin"; printf '#!/bin/sh\nexit 1\n' >"$d/bin/yq"; chmod +x "$d/bin/yq"; PATH="$d/bin:$PATH" expect_fail "failing yq" "$d"

d="$(copy)"; printf 'jobs:\n  a:\n    steps:\n      - run: sdkmanager --install x\n' >"$d/.github/workflows/sdk.yaml"; expect_fail "sdkmanager in a .yaml workflow" "$d"
d="$(copy)"; printf 'jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v6\n' >"$d/.github/workflows/sdk.yaml"; expect_fail "tag-pinned action in a .yaml workflow" "$d"
d="$(copy)"; sed -i.bak 's#script: echo .*#script: sdkmanager --install x#' "$d/.github/workflows/ci.yml"; expect_fail "sdkmanager in an action input" "$d"
d="$(copy)"; sed -i.bak '/pre-emulator-launch-script:/,+1d' "$d/.github/workflows/ci.yml"; expect_fail "emulator boot without a package check" "$d"
d="$(copy)"; sed -i.bak 's# || kill -9 "$PPID"##' "$d/.github/workflows/ci.yml"; expect_fail "package check that does not stop the boot" "$d"
d="$(copy)"; sed -i.bak '/inputs.files(robolectricRuntime)/d' "$d/app/build.gradle.kts"; expect_fail "Robolectric jars not test inputs" "$d"
d="$(copy)"; awk '/<component /{c++} c==1{b=b $0 ORS} {print} c==1 && /<\/component>/{printf "%s", b; c++}' "$root/gradle/verification-metadata.xml" >"$d/gradle/verification-metadata.xml"; expect_fail "component listed twice" "$d"

echo "check-supply-chain tests passed"
