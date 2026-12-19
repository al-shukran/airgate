#!/usr/bin/env bash
# Regression test for install-sdk-packages.sh with a fake sdkmanager: a package matching its pinned checksum passes,
# and a changed file, an extra file, a missing pin or a failed install each fail.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/install-sdk-packages.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The fake sdkmanager "installs" platforms;android-1 as one file whose content comes from $FAKE_CONTENT.
cat >"$work/sdkmanager" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == --licenses ]] && exit 0
pkg="${*: -1}"
[[ -n "${FAKE_FAIL:-}" ]] && exit 1
mkdir -p "$ANDROID_HOME/${pkg//;//}"
printf '%s' "$FAKE_CONTENT" >"$ANDROID_HOME/${pkg//;//}/android.jar"
echo '<package/>' >"$ANDROID_HOME/${pkg//;//}/package.xml"
EOF
chmod +x "$work/sdkmanager"
export SDKMANAGER="$work/sdkmanager" ANDROID_HOME="$work/sdk" SDK_PACKAGES_LOCK="$work/lock"

# Pin the hash of the genuine content.
echo "platforms;android-1 any 0 3" >"$SDK_PACKAGES_LOCK"
pinned="$( (FAKE_CONTENT=genuine "$script" "platforms;android-1" || true) | sed -n 's/.*installed \([0-9a-f]\{64\}\)).*/\1/p')"
[[ -n "$pinned" ]] || { echo "FAIL: no hash printed for an unpinned package"; exit 1; }
echo "platforms;android-1 any $pinned 3" >"$SDK_PACKAGES_LOCK"

# expect <exit status> <name> <command>...
expect() {
  local want="$1" name="$2" status=0
  shift 2
  "$@" >/dev/null 2>&1 || status=$?
  if [[ "$status" -ne "$want" ]]; then
    echo "FAIL: $name: expected exit $want, got $status"
    exit 1
  fi
}

expect 0 "pinned content" env FAKE_CONTENT=genuine "$script" "platforms;android-1"
expect 0 "check of pinned content" env FAKE_CONTENT=genuine "$script" --check "platforms;android-1"
expect 1 "changed content" env FAKE_CONTENT=tampered "$script" "platforms;android-1"
FAKE_CONTENT=genuine "$script" "platforms;android-1" >/dev/null
echo extra >"$ANDROID_HOME/platforms/android-1/extra.jar"
expect 1 "extra file in an installed package" "$script" --check "platforms;android-1"
expect 1 "package without a pin" env FAKE_CONTENT=genuine "$script" "platforms;android-2"
expect 3 "failed install" env FAKE_FAIL=1 FAKE_CONTENT=genuine "$script" "platforms;android-1"
expect 1 "check of a missing package" "$script" --check "platforms;android-3"

message="$(FAKE_CONTENT=genuine "$script" "platforms;android-2" || true)"
[[ "$message" == *"no checksum pinned"* ]] || { echo "FAIL: unpinned package not named: $message"; exit 1; }

# A preinstalled copy is removed, so its files (extra.jar above) cannot survive the install.
expect 0 "preinstalled copy replaced" env FAKE_CONTENT=genuine "$script" "platforms;android-1"

ln -s android.jar "$ANDROID_HOME/platforms/android-1/link"
expect 1 "added symlink" "$script" --check "platforms;android-1"
rm "$ANDROID_HOME/platforms/android-1/link"

expect 1 "second package is checked too" "$script" --check "platforms;android-1" "platforms;android-3"

# The fourth lock column is passed to sdkmanager as the channel.
cat >"$work/record" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$work/args"
exec "$work/sdkmanager" "\$@"
EOF
chmod +x "$work/record"
FAKE_CONTENT=genuine SDKMANAGER="$work/record" "$script" "platforms;android-1" >/dev/null
grep -q -- '--channel=3 --install' "$work/args" || { echo "FAIL: channel not passed to sdkmanager"; exit 1; }

echo "install-sdk-packages tests passed"
