#!/usr/bin/env bash
# Audits a release APK: no INTERNET permission, and the APK is signed by the
# one certificate whose SHA-256 is pinned in the build for self-defense.
# Usage: tools/verify-release.sh <apk> <BuildConfig.java> [expected-cert-sha256]
# The optional third argument (or EXPECTED_CERT_SHA256) is the known release
# certificate; when given, both the signer and the pin must equal it.
set -euo pipefail
apk="$1"
build_config="$2"
expected="${3:-${EXPECTED_CERT_SHA256:-}}"
sdk="${SDK:-${ANDROID_HOME:-}}"
# The build-tools version pinned by checksum, not whatever newer copy is installed.
pinned_version="$(sed -n 's/^build-tools;\([^ ]*\) .*/\1/p' "$(dirname "$0")/sdk-packages.lock" | head -1)"
build_tools="$sdk/build-tools/$pinned_version"
aapt="${AAPT:-$build_tools/aapt}"
apksigner="${APKSIGNER:-$build_tools/apksigner}"
lower() { tr '[:upper:]' '[:lower:]'; }

echo "== permissions audit =="
# Read the dump first: a failing aapt must fail the audit, not look permission-free.
perms="$("$aapt" dump permissions "$apk")" || { echo "ERROR: aapt could not dump the permissions"; exit 1; }
if ! grep -q '^package:' <<<"$perms"; then
  echo "ERROR: aapt printed no permission dump"
  exit 1
fi
if grep -i "android.permission.INTERNET" <<<"$perms"; then
  echo "ERROR: INTERNET permission found in release APK"
  exit 1
fi
echo "OK: no INTERNET permission"

echo "== signing certificate audit =="
certs="$("$apksigner" verify --print-certs "$apk")"
# apksigner labels signers per scheme or SDK range in newer versions ("Signer
# #1 certificate ...", "V2 Signer: certificate ..."), so count distinct certificates.
# Source stamp and rotation lineage certificates are not APK signers.
signers="$(printf '%s\n' "$certs" | sed -E '/^(Source Stamp Signer|Signer #[0-9]+ in lineage) /d' | sed -n 's/^.*[Ss]igner.* certificate SHA-256 digest: //p' | lower | sort -u)"
count="$(printf '%s\n' "$signers" | grep -c . || true)"
if [[ "$count" -ne 1 ]]; then
  echo "ERROR: expected exactly one signing certificate, found $count"
  printf '%s\n' "$certs"
  exit 1
fi
pinned="$(sed -n 's/.*EXPECTED_SIGNATURE_HASH = "\([^"]*\)".*/\1/p' "$build_config" | lower)"
if [[ -z "$pinned" ]]; then
  echo "ERROR: no EXPECTED_SIGNATURE_HASH in $build_config"
  exit 1
fi
if [[ "$signers" != "$pinned" ]]; then
  echo "ERROR: APK signer $signers does not match the pinned hash $pinned"
  exit 1
fi
if [[ -n "$expected" && "$pinned" != "$(printf '%s' "$expected" | lower)" ]]; then
  echo "ERROR: signer $pinned is not the expected release certificate $expected"
  exit 1
fi
echo "OK: signed by the pinned certificate $pinned"
