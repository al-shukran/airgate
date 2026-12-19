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
echo "verify-release tests passed"
