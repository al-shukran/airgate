#!/usr/bin/env bash
# Regression test: verify-release.sh and make use the build-tools pinned in tools/sdk-packages.lock, not the newest.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
version="$(sed -n 's/^build-tools;\([^ ]*\) .*/\1/p' "$here/sdk-packages.lock" | head -1)"
cert="$(printf 'a%.0s' {1..64})"

for v in "$version" 999.0.0; do
  mkdir -p "$work/build-tools/$v"
  printf '#!/bin/sh\necho "%s $*" >>"%s/used"\n' "$v" "$work" >"$work/build-tools/$v/aapt"
  echo 'echo "package: com.airgate"' >>"$work/build-tools/$v/aapt"
  { cat "$work/build-tools/$v/aapt"; echo "echo 'Signer #1 certificate SHA-256 digest: $cert'"; } >"$work/build-tools/$v/apksigner"
  chmod +x "$work/build-tools/$v/aapt" "$work/build-tools/$v/apksigner"
done
echo "EXPECTED_SIGNATURE_HASH = \"$cert\"" >"$work/BuildConfig.java"

env -u AAPT -u APKSIGNER SDK="$work" "$here/verify-release.sh" app.apk "$work/BuildConfig.java" >/dev/null
if grep -q '^999' "$work/used"; then
  echo "FAIL: verify-release.sh ran unpinned build-tools"
  exit 1
fi
if ! make -C "$here/.." -n verify-release SDK="$work" | grep -Fq "AAPT=\"$work/build-tools/$version/aapt\""; then
  echo "FAIL: make verify-release does not default to the pinned build-tools"
  exit 1
fi
echo "verify-release tools tests passed"
