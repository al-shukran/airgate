#!/usr/bin/env bash
# Installs Android SDK packages with sdkmanager and fails unless each installed package matches the SHA-256 pinned in
# tools/sdk-packages.lock. sdkmanager only checks a download against the checksum in Google's current repository
# index, so a changed package would otherwise be used without notice.
#
# Usage: tools/install-sdk-packages.sh [--check] <package>...
#   --check  verify already installed packages; install nothing
# Exit status: 0 all verified, 1 a package is missing or does not match its pin, 3 sdkmanager failed (worth a retry).
# Needs ANDROID_HOME. A package that is not pinned for this OS fails and prints the hash to pin: compute it from a
# trusted install, review it, and add "<package> <os> <sha256> [channel]" to the lock file.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
lock="${SDK_PACKAGES_LOCK:-$here/sdk-packages.lock}"
sdkmanager="${SDKMANAGER:-$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager}"
case "$(uname -s)" in
  Darwin) os=macos ;;
  Linux) os=linux ;;
  *) echo "unsupported OS: $(uname -s)"; exit 1 ;;
esac

check_only=false
if [[ "${1:-}" == "--check" ]]; then
  check_only=true
  shift
fi
[[ $# -gt 0 ]] || { echo "usage: $0 [--check] <package>..."; exit 1; }

# Hash of every file path and content (and symlink target) under a package, except the package.xml sdkmanager writes.
tree_hash() {
  (
    cd "$1"
    find . -type f ! -path ./package.xml -print0 | LC_ALL=C sort -z | xargs -0 shasum -a 256
    find . -type l -print0 | LC_ALL=C sort -z | while IFS= read -r -d '' link; do
      printf '%s -> %s\n' "$link" "$(readlink "$link")"
    done
  ) | shasum -a 256 | cut -d' ' -f1
}

fail=0
for pkg in "$@"; do
  entry="$(awk -v p="$pkg" -v o="$os" '$1 == p && ($2 == o || $2 == "any") { print; exit }' "$lock")"
  dir="$ANDROID_HOME/${pkg//;//}"
  if ! $check_only; then
    channel="$(awk '{ print $4 }' <<<"$entry")"
    # Remove a preinstalled copy so the runner image cannot supply a different revision.
    rm -rf "$dir"
    yes 2>/dev/null | "$sdkmanager" --licenses >/dev/null 2>&1 || true
    "$sdkmanager" ${channel:+"--channel=$channel"} --install "$pkg" >/dev/null || { echo "$pkg: sdkmanager failed"; exit 3; }
  fi
  if [[ ! -d "$dir" ]]; then
    echo "$pkg: not installed"
    fail=1
    continue
  fi
  actual="$(tree_hash "$dir")"
  expected="$(awk '{ print $3 }' <<<"$entry")"
  if [[ -z "$expected" ]]; then
    echo "$pkg: no checksum pinned for $os in ${lock##*/} (installed: $actual)"
    fail=1
  elif [[ "$actual" != "$expected" ]]; then
    echo "$pkg: checksum mismatch (pinned $expected, installed $actual)"
    fail=1
  else
    echo "$pkg: verified"
  fi
done
exit "$fail"
