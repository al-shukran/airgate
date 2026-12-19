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
  mkdir -p "$dir/.github/workflows" "$dir/gradle/wrapper" "$dir/buildSrc"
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

echo "check-supply-chain tests passed"
