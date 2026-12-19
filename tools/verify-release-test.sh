#!/usr/bin/env bash
# Regression test for verify-release.sh against a built release APK: the real
# pin passes, and a different pin or a different expected certificate fails.
# Usage: tools/verify-release-test.sh <apk> <BuildConfig.java>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
apk="$1"
build_config="$2"
other="$(printf 'f%.0s' {1..64})"

"$here/verify-release.sh" "$apk" "$build_config" >/dev/null

tmp="$(mktemp)"
sed "s/EXPECTED_SIGNATURE_HASH = \"[^\"]*\"/EXPECTED_SIGNATURE_HASH = \"$other\"/" "$build_config" > "$tmp"
if "$here/verify-release.sh" "$apk" "$tmp" >/dev/null 2>&1; then
  echo "FAIL: an APK signed by another certificate than the pin passed"
  exit 1
fi
rm -f "$tmp"

if "$here/verify-release.sh" "$apk" "$build_config" "$other" >/dev/null 2>&1; then
  echo "FAIL: a signer other than the expected release certificate passed"
  exit 1
fi
pinned="$(sed -n 's/.*EXPECTED_SIGNATURE_HASH = "\([^"]*\)".*/\1/p' "$build_config")"
"$here/verify-release.sh" "$apk" "$build_config" "$pinned" >/dev/null || { echo "FAIL: the expected release certificate was rejected"; exit 1; }

stubs="$(mktemp -d)"
stub() {
  printf '#!/bin/sh\n%s\n' "$2" >"$stubs/$1"
  chmod +x "$stubs/$1"
}

if AAPT="$stubs/missing" "$here/verify-release.sh" "$apk" "$build_config" >/dev/null 2>&1; then
  echo "FAIL: a missing aapt passed the permission audit"
  exit 1
fi

stub aapt 'echo "package: com.airgate"; exit 1'
if AAPT="$stubs/aapt" "$here/verify-release.sh" "$apk" "$build_config" >/dev/null 2>&1; then
  echo "FAIL: a failing aapt passed the permission audit"
  exit 1
fi

stub aapt 'echo "package: com.airgate"; echo "uses-permission: name=\"android.permission.INTERNET\""'
if out="$(AAPT="$stubs/aapt" "$here/verify-release.sh" "$apk" "$build_config" 2>&1)" ||
  [[ "$out" != *"INTERNET permission found"* ]]; then
  echo "FAIL: an INTERNET permission was not reported"
  exit 1
fi

stub apksigner "echo 'Signer #1 certificate SHA-256 digest: $pinned'; echo 'Source Stamp Signer certificate SHA-256 digest: $other'; echo 'Signer #1 in lineage certificate SHA-256 digest: $other'"
APKSIGNER="$stubs/apksigner" "$here/verify-release.sh" "$apk" "$build_config" >/dev/null || { echo "FAIL: a source stamp or lineage certificate was counted as a signer"; exit 1; }

stub apksigner "echo 'Signer #1 certificate SHA-256 digest: $pinned'; echo 'Signer #2 certificate SHA-256 digest: $other'"
if APKSIGNER="$stubs/apksigner" "$here/verify-release.sh" "$apk" "$build_config" >/dev/null 2>&1; then
  echo "FAIL: an APK with two signers passed"
  exit 1
fi
rm -rf "$stubs"

echo "verify-release tests passed"
