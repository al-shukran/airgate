#!/usr/bin/env bash
# Supply-chain guard for the build: fails when a CI action is not pinned to a
# full commit SHA, when the Gradle wrapper has no distribution checksum, or when
# dependency verification metadata or the buildSrc dependency lock is missing or
# repeats a component, when a workflow runs sdkmanager itself instead of tools/install-sdk-packages.sh or boots an
# emulator without verifying the packages first, or when the Robolectric jars are not test inputs.
# Also fails when dependency verification is lowered from strict (property, start flag, build code, init script,
# metadata rewrite, trusted artifacts, ignored keys) or a dependency lock is missing, when CI can skip a change or has
# no gate job, when CI does not run this guard, the unit tests or the release audit, when a job holding release secrets
# does not wait for CI or does not check the signer against the previous release certificate, and when no CodeQL job
# builds the Java/Kotlin code on a schedule or on each push to master.
# Usage: tools/check-supply-chain.sh [repo-root]
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
fail=0

# Workflows plus every local composite action they reach.
shopt -s nullglob
files=("$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml)
# The emulator action installs packages with sdkmanager and then boots; this must run in between.
emulator_check='rm -rf "$ANDROID_HOME/build-tools/37.0.0" "$ANDROID_HOME/platforms/android-35" && tools/install-sdk-packages.sh --check "platforms;android-37.0" "build-tools;36.0.0" platform-tools emulator "system-images;android-35;default;x86_64" || kill -9 "$PPID"'
seen=" "
i=0
while ((i < ${#files[@]})); do
  wf="${files[i]}"
  i=$((i + 1))
  name="${wf#"$root"/}"
  # Parse the YAML so comments, quoting and flow style cannot hide a ref.
  # A missing or failing yq must fail the check, not list no refs.
  if ! refs="$(yq '.. | select(tag == "!!map" and has("uses")) | .uses' "$wf")"; then
    echo "cannot parse $name with yq"
    fail=1
    continue
  fi
  while IFS= read -r ref; do
    [[ -z "$ref" || "$ref" == "null" ]] && continue
    if [[ "$ref" == ./* ]]; then
      local_path="$root/${ref#./}"
      # A reusable workflow is scanned above; an action is its action file.
      [[ "$ref" == ./.github/workflows/* && -f "$local_path" ]] && continue
      action=""
      for candidate in "$local_path/action.yml" "$local_path/action.yaml"; do
        [[ -f "$candidate" ]] && action="$candidate"
      done
      if [[ -z "$action" ]]; then
        echo "no action file for $ref in $name"
        fail=1
      elif [[ "$seen" != *" $action "* ]]; then
        seen="$seen$action "
        files+=("$action")
      fi
      continue
    fi
    if ! [[ "$ref" =~ ^[^@[:space:]]+@[0-9a-f]{40}$ ]]; then
      echo "unpinned action in $name: $ref"
      fail=1
    fi
  done <<<"$refs"

  # Every string value, not only run: action inputs, env and matrix values reach a shell too.
  if ! values="$(yq '.. | select(tag == "!!str")' "$wf")"; then
    echo "cannot parse $name with yq"
    fail=1
  elif grep -v '^[[:space:]]*#' <<<"$values" | grep -q sdkmanager; then
    echo "$name runs sdkmanager directly; use tools/install-sdk-packages.sh"
    fail=1
  fi

  if ! scripts="$(yq '.. | select(tag == "!!map" and has("uses")) | select(.uses == "*android-emulator-runner@*") |
    .with."pre-emulator-launch-script" // "missing"' "$wf")"; then
    echo "cannot parse $name with yq"
    fail=1
  fi
  while IFS= read -r script; do
    if [[ -n "$script" && "$script" != "$emulator_check" ]]; then
      echo "$name: emulator action does not verify the SDK packages before boot"
      fail=1
    fi
  done <<<"$scripts"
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

if [[ -f "$meta" ]] && grep -Eq '<(trusted-artifacts|ignored-keys)' "$meta"; then
  echo "gradle/verification-metadata.xml trusts artifacts or ignores keys without checking them"
  fail=1
fi

for lock in buildSrc/gradle.lockfile app/gradle.lockfile settings-gradle.lockfile; do
  if ! [[ -f "$root/$lock" ]]; then
    echo "$lock is missing"
    fail=1
  fi
done

# Gradle lowers dependency verification to lenient or off from a property, a start flag (--dependency-verification,
# -F) or build code, and skips it from an init script (--init-script, -I) or a metadata rewrite
# (--write-verification-metadata, -M), which accepts any checksum. Only strict is accepted wherever a mode is named;
# build code may not set the mode at all. Every Gradle script, properties file and Makefile in the tree is read, so a
# file applied, included or copied into the Gradle user home is read too.
weak_modes() {
  local text
  text="$(cat)"
  { grep -oEi "dependency[.-]?verification(mode)?([[:space:]=]+[\"']?[^[:space:]\"')]*)?" <<<"$text" || true
    grep -E "gradlew|GRADLE|(^|[[:space:]/\"'])gradle([[:space:]\"']|$)" <<<"$text" |
      grep -oE "(^|[[:space:]\"'])(-[FIM]|--init-script|--write-verification-metadata)([[:space:]=]+[\"']?[^[:space:]\"']*|[^[:space:]\"']*)" || true
  } | grep -Eiv "(verification|-F)[[:space:]=]+[\"']?strict$" || true
}
gradle_inputs=("$root"/gradle/wrapper/*)
while IFS= read -r -d '' src; do gradle_inputs+=("$src"); done < <(find "$root" -mindepth 1 \( -name '.?*' -o -name build -o -name node_modules \) -type d -prune -o \
  -type f \( -name '*.gradle' -o -name '*.kts' -o -name '*.properties' -o -name '*.mk' -o -name Makefile \) -print0)
while IFS= read -r src; do gradle_inputs+=("$src"); done < <(find "$root/buildSrc/src/main" -type f 2>/dev/null)
for src in "${gradle_inputs[@]}" "${files[@]}"; do
  [[ -f "$src" ]] || continue
  case "$src" in
    *.yml | *.yaml) text="$(yq '.. | select(tag == "!!str")' "$src")" || { echo "cannot parse ${src#"$root"/} with yq"; fail=1; continue; } ;;
    *.jar) continue ;;
    *) text="$(cat "$src")" ;;
  esac
  if [[ -n "$(weak_modes <<<"$text")" ]]; then
    echo "${src#"$root"/} lowers dependency verification (a mode other than strict, an init script or a metadata rewrite)"
    fail=1
  fi
done

# CI must run on every change, so its gate job always reports, and the gate must wait for every other job.
ci="$root/.github/workflows/ci.yml"
if [[ "$(yq '(.on | has("pull_request")) and (.on | has("workflow_call")) and
  ([.on[] | select(tag == "!!map") | (has("paths") or has("paths-ignore"))] | any | not) and
  (.jobs."ci-ok".if == "always()") and
  ([.jobs | keys | .[] | select(. != "ci-ok")] | sort | join(",")) == ([.jobs."ci-ok".needs[]] | sort | join(","))' "$ci")" != true ]]; then
  echo "ci.yml can skip a change, is not callable, or its ci-ok gate does not wait for every job"
  fail=1
fi

# A job or step counts as run only when it cannot be skipped and its failure cannot be ignored.
sure='select((has("if") or has("continue-on-error")) | not)'

# CI runs this guard, the unit tests and the release audit.
ci_runs="$(yq ".jobs[] | $sure | .steps[] | $sure | .run // \"\"" "$ci")"
for required in 'tools/check-supply-chain\.sh' \
  '\./gradlew :buildSrc:test :app:testDebugUnitTest' \
  'make verify-release SDK="\$ANDROID_HOME" BUILD_TOOLS="\$ANDROID_HOME/build-tools/[0-9.]+"'; do
  if ! grep -Exq "$required" <<<"$ci_runs"; then
    echo "ci.yml does not run, or may skip or ignore: ${required//\\/}"
    fail=1
  fi
done

# Every release job that holds secrets (an environment) waits for a job that runs ci.yml on the tagged commit, and
# checks the signer against the certificate read from the previous release.
release="$root/.github/workflows/release.yml"
ci_jobs=" $(yq '.jobs | to_entries | .[] | select(.value.uses == "./.github/workflows/ci.yml") | .key' "$release" | tr '\n' ' ')"
release_jobs="$(yq '.jobs | to_entries | .[] | select(.value | has("environment")) | .key' "$release")"
if [[ -z "$release_jobs" ]]; then
  echo "release.yml: no job has a release environment"
  fail=1
fi
while IFS= read -r job; do
  [[ -z "$job" ]] && continue
  gated=0
  while IFS= read -r need; do
    [[ -n "$need" && "$ci_jobs" == *" $need "* ]] && gated=1
  done < <(job="$job" yq '[.jobs[strenv(job)].needs] | flatten | .[] | select(. != null)' "$release")
  if [[ "$gated" -ne 1 ]] || [[ "$(job="$job" yq '.jobs[strenv(job)].if // ""' "$release")" != "" ]]; then
    echo "release.yml: job $job holds release secrets without waiting for CI on the tagged commit"
    fail=1
  fi
  steps=".jobs[strenv(job)].steps[] | $sure"
  previous="$(job="$job" yq "$steps | select(.id == \"previous\") | .run // \"\"" "$release")"
  reads_cert=".env.EXPECTED_CERT_SHA256 == \"\${{ steps.previous.outputs.cert }}\""
  audit="$(job="$job" yq "$steps | select($reads_cert) | .run // \"\"" "$release")"
  # A step output is empty until that step has run, so "previous" must be the first of the two.
  order="$(job="$job" yq "$steps | select(.id == \"previous\" or $reads_cert) | .id // \"\"" "$release")"
  if [[ "${order%%$'\n'*}" != previous ]] ||
    ! grep -Eq '^ *gh release download "\$prev" ' <<<"$previous" ||
    ! grep -Fxq 'echo "cert=$certs" >>"$GITHUB_OUTPUT"' <<<"$previous" ||
    ! grep -Fxq 'make verify-release SDK="$ANDROID_HOME" BUILD_TOOLS="$BUILD_TOOLS" EXPECTED_CERT_SHA256="$EXPECTED_CERT_SHA256"' <<<"$audit"; then
    echo "release.yml: job $job does not run make verify-release against the previous release certificate"
    fail=1
  fi
done <<<"$release_jobs"

# Kotlin is only scanned when CodeQL watches a real build of it, on a schedule or on each push to master.
codeql=0
for wf in "$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml; do
  n="$(yq '[select((.on.schedule // [] | any_c(has("cron"))) or ((.on.push.branches // [] | any_c(. == "master")) and
    (.on.push | (has("paths") or has("paths-ignore")) | not))) | .jobs[] | '"$sure"' | .steps |= map('"$sure"') |
    select((.steps | any_c(.uses == "github/codeql-action/init@*" and .with.languages == "java-kotlin" and .with."build-mode" == "manual")) and
    (.steps | any_c((.run // "") | test("gradlew .*assemble"))) and (.steps | any_c(.uses == "github/codeql-action/analyze@*")))] | length' "$wf")" || n=0
  [[ "$n" -gt 0 ]] && codeql=1
done
if [[ "$codeql" -ne 1 ]]; then
  echo "no CodeQL workflow analyzes java-kotlin with a manual build on a schedule or a push to master"
  fail=1
fi

if [[ "$fail" -ne 0 ]]; then
  echo "supply-chain check FAILED"
  exit 1
fi
echo "supply-chain check passed"
