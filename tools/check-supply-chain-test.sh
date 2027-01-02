#!/usr/bin/env bash
# Regression test for check-supply-chain.sh: the real tree passes, and each
# weakened copy (tag-pinned action, missing wrapper checksum, missing
# verification metadata, missing lock, verification lowered from strict or skipped, CI that
# can skip a change, a release that does not wait for CI, no Kotlin CodeQL scan, CI that does not run the guard,
# the unit tests or the release audit, CodeQL without a schedule or a push to master, a release that does not
# compare the signer with the previous release, a release audit after publishing, a required command only present
# as text, a gate job that does not check results, a release job outside release.yml, a token in env, or CodeQL
# that cannot upload or run) fails.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
check="$here/check-supply-chain.sh"

"$check" "$root" >/dev/null

copy() {
  local dir
  dir="$(mktemp -d)"
  mkdir -p "$dir/.github/workflows" "$dir/gradle/wrapper" "$dir/buildSrc" "$dir/app"
  cp "$root/app/build.gradle.kts" "$root/app/gradle.lockfile" "$dir/app/"
  cp "$root/gradle.properties" "$root/Makefile" "$root/settings.gradle.kts" "$root/settings-gradle.lockfile" "$dir/"
  cp "$root/buildSrc/build.gradle.kts" "$dir/buildSrc/"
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

# Dependency verification lowered from strict, or a lock missing.
d="$(copy)"; echo 'org.gradle.dependency.verification=lenient' >>"$d/gradle.properties"; expect_fail "lenient verification in gradle.properties" "$d"
d="$(copy)"; sed -i.bak 's#^org.gradle.jvmargs=.*#& -Dorg.gradle.dependency.verification=off#' "$d/gradle.properties"; expect_fail "verification off in org.gradle.jvmargs" "$d"
d="$(copy)"; sed -i.bak 's#^GRADLE .*#GRADLE ?= ./gradlew --dependency-verification=off#' "$d/Makefile"; expect_fail "verification off in a Makefile flag" "$d"
d="$(copy)"; sed -i.bak 's#^GRADLE .*#GRADLE ?= ./gradlew -F lenient#' "$d/Makefile"; expect_fail "verification lowered by the -F flag" "$d"
d="$(copy)"; sed -i.bak 's#^GRADLE .*#GRADLE ?= ./gradlew -M sha256#' "$d/Makefile"; expect_fail "metadata rewrite (-M) in a Makefile flag" "$d"
d="$(copy)"; sed -i.bak 's#run: ./gradlew :app:lintDebug#run: ./gradlew --write-verification-metadata sha256 :app:lintDebug#' "$d/.github/workflows/ci.yml"; expect_fail "metadata rewrite in a workflow flag" "$d"
d="$(copy)"; sed -i.bak 's#^GRADLE .*#GRADLE ?= ./gradlew --init-script gradle/ci.gradle#' "$d/Makefile"; expect_fail "init script in a Makefile flag" "$d"
d="$(copy)"; mkdir -p "$d/tools"; echo 'allprojects { configurations.all { resolutionStrategy.disableDependencyVerification() } }' >"$d/tools/ci.init.gradle.kts"; expect_fail "verification disabled in a script outside the build files" "$d"
d="$(copy)"; mkdir -p "$d/tools"; echo 'GRADLE += --dependency-verification=off' >"$d/tools/flags.mk"; expect_fail "verification off in an included Makefile" "$d"
d="$(copy)"; mkdir -p "$d/tools"; echo 'org.gradle.dependency.verification=off' >"$d/tools/ci-gradle.properties"; expect_fail "verification off in a properties file outside the root" "$d"
d="$(copy)"; printf '\ncheck-lock:\n\tgrep -Fq lockAllConfigurations app/build.gradle.kts\n' >>"$d/Makefile"
"$check" "$d" >/dev/null || { echo "FAIL: grep -F on a Gradle build file was rejected"; exit 1; }; rm -rf "$d"
d="$(copy)"; sed -i.bak 's#run: ./gradlew :app:lintDebug#run: ./gradlew --dependency-verification=lenient :app:lintDebug#' "$d/.github/workflows/ci.yml"; expect_fail "verification lowered in a workflow flag" "$d"
d="$(copy)"; yq -i '.env.GRADLE_OPTS = "-Dorg.gradle.dependency.verification=off"' "$d/.github/workflows/ci.yml"; expect_fail "verification off in workflow env" "$d"
d="$(copy)"; echo 'gradle.startParameter.dependencyVerificationMode = org.gradle.api.artifacts.verification.DependencyVerificationMode.LENIENT' >>"$d/settings.gradle.kts"; expect_fail "verification mode set in build code" "$d"
d="$(copy)"; sed -i.bak 's#</configuration>#<trusted-artifacts><trust group=".*" regex="true"/></trusted-artifacts></configuration>#' "$d/gradle/verification-metadata.xml"; expect_fail "every artifact trusted" "$d"
d="$(copy)"; sed -i.bak 's#</configuration>#<ignored-keys><ignored-key id="0123456789ABCDEF"/></ignored-keys></configuration>#' "$d/gradle/verification-metadata.xml"; expect_fail "ignored keys" "$d"
d="$(copy)"; rm "$d/app/gradle.lockfile"; expect_fail "missing app lock" "$d"
d="$(copy)"; sed -i.bak 's#^GRADLE .*#GRADLE ?= ./gradlew --dependency-verification=strict#' "$d/Makefile"
"$check" "$d" >/dev/null || { echo "FAIL: an explicit strict verification flag was rejected"; exit 1; }; rm -rf "$d"

# CI that can skip a change or pass without every job, and a release that does not wait for CI.
d="$(copy)"; yq -i '.on.pull_request = {"paths": ["app/**"]}' "$d/.github/workflows/ci.yml"; expect_fail "CI path filter" "$d"
d="$(copy)"; yq -i '.on.push.paths-ignore = ["**.md"]' "$d/.github/workflows/ci.yml"; expect_fail "CI paths-ignore" "$d"
d="$(copy)"; yq -i 'del(.on.workflow_call)' "$d/.github/workflows/ci.yml"; expect_fail "CI not callable by the release" "$d"
d="$(copy)"; yq -i 'del(.jobs."ci-ok")' "$d/.github/workflows/ci.yml"; expect_fail "no CI gate job" "$d"
d="$(copy)"; yq -i '.jobs."ci-ok".needs = ["checks"]' "$d/.github/workflows/ci.yml"; expect_fail "CI gate that skips a job" "$d"
d="$(copy)"; yq -i 'del(.jobs."ci-ok".if)' "$d/.github/workflows/ci.yml"; expect_fail "CI gate skipped when a job fails" "$d"
d="$(copy)"; yq -i 'del(.jobs.release.needs)' "$d/.github/workflows/release.yml"; expect_fail "release without CI" "$d"
d="$(copy)"; yq -i '.jobs.release.if = "always()"' "$d/.github/workflows/release.yml"; expect_fail "release that runs when CI fails" "$d"
d="$(copy)"; yq -i '.jobs.ci.uses = "./.github/workflows/other.yml"' "$d/.github/workflows/release.yml"; expect_fail "release gated on another workflow" "$d"

# No Kotlin code scanning with a real build.
d="$(copy)"; rm "$d/.github/workflows/codeql.yml"; expect_fail "no CodeQL workflow" "$d"
d="$(copy)"; yq -i '(.jobs[].steps[] | select(.with.languages == "java-kotlin")).with.build-mode = "none"' "$d/.github/workflows/codeql.yml"; expect_fail "Kotlin scanned without a build" "$d"
d="$(copy)"; yq -i 'del(.jobs[].steps[] | select(.run // "" | test("gradlew")))' "$d/.github/workflows/codeql.yml"; expect_fail "CodeQL build step removed" "$d"

# CI that no longer runs a required check, or runs it where it can be skipped or its failure ignored.
step() { echo ".jobs.checks.steps[] | select(.name == \"$1\")"; }
d="$(copy)"; yq -i "del($(step 'Supply-chain checks'))" "$d/.github/workflows/ci.yml"; expect_fail "supply-chain step removed" "$d"
d="$(copy)"; yq -i "del($(step 'Release build audit*'))" "$d/.github/workflows/ci.yml"; expect_fail "release audit step removed" "$d"
d="$(copy)"; yq -i "del($(step 'Unit tests'))" "$d/.github/workflows/ci.yml"; expect_fail "unit test step removed" "$d"
d="$(copy)"; sed -i.bak '/^ *tools\/check-supply-chain\.sh$/d' "$d/.github/workflows/ci.yml"; expect_fail "step kept but guard not run" "$d"
d="$(copy)"; sed -i.bak 's#^ *tools/check-supply-chain\.sh$#& || true#' "$d/.github/workflows/ci.yml"; expect_fail "guard failure ignored" "$d"
d="$(copy)"; yq -i "($(step 'Unit tests')).if = \"false\"" "$d/.github/workflows/ci.yml"; expect_fail "unit test step skipped" "$d"
d="$(copy)"; yq -i '.jobs.checks.continue-on-error = true' "$d/.github/workflows/ci.yml"; expect_fail "CI job whose failure is ignored" "$d"

# A release that does not compare the signer with the previous release certificate.
d="$(copy)"; sed -i.bak 's#run: make verify-release .*#run: make release#' "$d/.github/workflows/release.yml"; expect_fail "release without the audit" "$d"
d="$(copy)"; yq -i '(.jobs.release.steps[] | select(.env | has("EXPECTED_CERT_SHA256"))).env.EXPECTED_CERT_SHA256 = ""' "$d/.github/workflows/release.yml"; expect_fail "release audit without a certificate" "$d"
d="$(copy)"; sed -i.bak '/gh release download "$prev"/d' "$d/.github/workflows/release.yml"; expect_fail "certificate not read from the previous release" "$d"
d="$(copy)"; yq -i '(.jobs.release.steps[] | select(.id == "previous")).if = "false"' "$d/.github/workflows/release.yml"; expect_fail "previous certificate step skipped" "$d"
d="$(copy)"; yq -i '.jobs.release.steps |= (filter(.id != "previous") + filter(.id == "previous"))' "$d/.github/workflows/release.yml"; expect_fail "previous certificate read after the audit" "$d"
d="$(copy)"; yq -i 'del(.jobs.release.environment)' "$d/.github/workflows/release.yml"; expect_fail "no release environment" "$d"

# CodeQL needs a trigger that reaches master: a schedule or a push.
d="$(copy)"; yq -i '.on = {"workflow_dispatch": {}}' "$d/.github/workflows/codeql.yml"; expect_fail "CodeQL on manual start only" "$d"
d="$(copy)"; yq -i '.on = {"push": {"branches": ["other"]}}' "$d/.github/workflows/codeql.yml"; expect_fail "CodeQL push to another branch only" "$d"
d="$(copy)"; yq -i '.on = {"push": {"branches": ["master"], "paths": ["docs/**"]}}' "$d/.github/workflows/codeql.yml"; expect_fail "CodeQL push limited to some paths" "$d"
d="$(copy)"; yq -i '.jobs."java-kotlin".if = "false"' "$d/.github/workflows/codeql.yml"; expect_fail "CodeQL job skipped" "$d"
for only in push schedule; do
  d="$(copy)"; only="$only" yq -i '.on |= with_entries(select(.key == strenv(only)))' "$d/.github/workflows/codeql.yml"
  "$check" "$d" >/dev/null || { echo "FAIL: CodeQL with only a $only trigger was rejected"; exit 1; }; rm -rf "$d"
done

# Issue #199: close the remaining gaps in the supply-chain guard.
set_run() { # workflow file, yq selector for the step, run text
  local wf="$1" sel="$2" run="$3"
  run="$run" yq -i "($sel).run = strenv(run)" "$wf"
}
audit_step='.jobs.release.steps[] | select(.env | has("EXPECTED_CERT_SHA256"))'
ci_check_step='.jobs.checks.steps[] | select(.name == "Supply-chain checks")'

# Item 1: the release audit runs before the first publish step, with no build in between.
d="$(copy)"; yq -i '(.jobs.release.steps | to_entries | map(select(.value.env.EXPECTED_CERT_SHA256 != null)) | .[0]) as $e | (.jobs.release.steps |= (.[0:($e.key)] + .[($e.key)+1:] + [$e.value]))' "$d/.github/workflows/release.yml"
expect_fail "release audit moved after publishing" "$d"
d="$(copy)"; yq -i '(.jobs.release.steps | to_entries | map(select(.value.env.EXPECTED_CERT_SHA256 != null)) | .[0].key) as $i | (.jobs.release.steps |= (.[0:(($i)+1)] + [{"name":"Rebuild","run":"make release"}] + .[(($i)+1):]))' "$d/.github/workflows/release.yml"
expect_fail "build after the release audit and before publishing" "$d"
d="$(copy)"; yq -i '(.jobs.release.steps[] | select((.run // "") | test("gh release create"))).run |= sub("gh release create "; "gh release \\\ncreate ")' "$d/.github/workflows/release.yml"
yq -i '(.jobs.release.steps | to_entries | map(select(.value.env.EXPECTED_CERT_SHA256 != null)) | .[0]) as $e | (.jobs.release.steps |= (.[0:($e.key)] + .[($e.key)+1:])) | (.jobs.release.steps | to_entries | map(select(.value.name == "Create a draft release with the APK and checksums")) | .[0].key) as $c | (.jobs.release.steps |= (.[0:(($c)+1)] + [$e.value] + .[(($c)+1):]))' "$d/.github/workflows/release.yml"
expect_fail "release audit after a publish split across lines" "$d"
d="$(copy)"; yq -i '(.jobs.release.steps | to_entries | map(select(.value.env.EXPECTED_CERT_SHA256 != null)) | .[0].key) as $i | (.jobs.release.steps |= (.[0:(($i)+1)] + [{"name":"Rebuild","run":"./grad\\\nlew :app:assembleRelease"}] + .[(($i)+1):]))' "$d/.github/workflows/release.yml"
expect_fail "build split across lines after the release audit" "$d"

# Item 2: a required command counts only as a complete command of its own step, with no shell,
# working-directory or defaults override.
d="$(copy)"; set_run "$d/.github/workflows/ci.yml" "$ci_check_step" "$(printf 'exit 0\ntools/check-supply-chain.sh\n')"
expect_fail "guard after exit 0" "$d"
d="$(copy)"; set_run "$d/.github/workflows/ci.yml" "$ci_check_step" "$(printf 'if false; then\ntools/check-supply-chain.sh\nfi\n')"
expect_fail "guard inside a false branch" "$d"
d="$(copy)"; set_run "$d/.github/workflows/ci.yml" "$ci_check_step" "$(printf 'cat <<EOF\ntools/check-supply-chain.sh\nEOF\n')"
expect_fail "guard inside a here-document" "$d"
d="$(copy)"; set_run "$d/.github/workflows/ci.yml" "$ci_check_step" "$(printf 'check() {\ntools/check-supply-chain.sh\n}\n')"
expect_fail "guard inside an uncalled function" "$d"
d="$(copy)"; set_run "$d/.github/workflows/ci.yml" "$ci_check_step" "$(printf 'echo \\\ntools/check-supply-chain.sh\n')"
expect_fail "guard as an echo argument" "$d"
d="$(copy)"; set_run "$d/.github/workflows/ci.yml" "$ci_check_step" "$(printf 'set +e\ntools/check-supply-chain.sh\ntrue\n')"
expect_fail "guard failure masked by set +e and true" "$d"
d="$(copy)"; yq -i "($ci_check_step).shell = \"true {0}\"" "$d/.github/workflows/ci.yml"
expect_fail "guard step with a shell override" "$d"
d="$(copy)"; yq -i '.defaults.run.shell = "true {0}"' "$d/.github/workflows/ci.yml"
expect_fail "workflow defaults shell override" "$d"
d="$(copy)"; yq -i '(.jobs.checks.steps[] | select(.name == "Unit tests")).working-directory = "app"' "$d/.github/workflows/ci.yml"
expect_fail "unit test step with another working-directory" "$d"
d="$(copy)"; yq -i "($audit_step).shell = \"true {0}\"" "$d/.github/workflows/release.yml"
expect_fail "release audit step with a shell override" "$d"
d="$(copy)"; set_run "$d/.github/workflows/release.yml" "$audit_step" "$(printf 'exit 0\nmake verify-release SDK="$ANDROID_HOME" BUILD_TOOLS="$BUILD_TOOLS" EXPECTED_CERT_SHA256="$EXPECTED_CERT_SHA256"\n')"
expect_fail "release audit after exit 0" "$d"

# Item 3: the CI gate runs its result check and may not be skipped or ignored.
d="$(copy)"; yq -i '.jobs."ci-ok".steps[0].run = "true"' "$d/.github/workflows/ci.yml"
expect_fail "gate step that does not check results" "$d"
d="$(copy)"; yq -i '.jobs."ci-ok".steps[0].continue-on-error = true' "$d/.github/workflows/ci.yml"
expect_fail "gate step whose failure is ignored" "$d"
d="$(copy)"; yq -i '.jobs."ci-ok".continue-on-error = true' "$d/.github/workflows/ci.yml"
expect_fail "gate job whose failure is ignored" "$d"
d="$(copy)"; yq -i '.jobs."ci-ok".steps[0].shell = "true {0}"' "$d/.github/workflows/ci.yml"
expect_fail "gate step with a shell override" "$d"

# Item 4: every job in every workflow with an environment or contents: write follows the release rules.
d="$(copy)"; printf 'name: Other release\non:\n  push:\n    tags: ["v*"]\npermissions: {}\njobs:\n  release:\n    runs-on: ubuntu-latest\n    environment: release\n    permissions:\n      contents: write\n    steps:\n      - run: make release\n' >"$d/.github/workflows/other.yml"
expect_fail "second release workflow without CI or audit" "$d"
d="$(copy)"; yq -i '.jobs.publish = {"runs-on":"ubuntu-latest","permissions":{"contents":"write"},"steps":[{"run":"make release"}]}' "$d/.github/workflows/release.yml"
expect_fail "second contents-write job in release.yml" "$d"
d="$(copy)"; printf 'name: Other\non: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make release\n' >"$d/.github/workflows/other2.yml"
expect_fail "workflow write-all job without CI or audit" "$d"

# Item 5: no token in workflow or release-job env.
d="$(copy)"; yq -i '.env.GH_TOKEN = "${{ github.token }}"' "$d/.github/workflows/release.yml"
expect_fail "GH_TOKEN in workflow env" "$d"
d="$(copy)"; yq -i '.jobs.release.env.GH_TOKEN = "${{ github.token }}"' "$d/.github/workflows/release.yml"
expect_fail "GH_TOKEN in release job env" "$d"
d="$(copy)"; yq -i '.jobs.release.env.TOKEN = "${{ github.token }}"' "$d/.github/workflows/release.yml"
expect_fail "renamed token in release job env" "$d"

# Item 6: CodeQL uploads results, triggers runnably and does not wait on a skipped job.
d="$(copy)"; yq -i '(.jobs."java-kotlin".steps[] | select(.uses | test("codeql-action/analyze"))).with.upload = "never"' "$d/.github/workflows/codeql.yml"
expect_fail "CodeQL analyze that never uploads" "$d"
d="$(copy)"; yq -i '.on = {"push": {"branches": ["master", "!master"]}}' "$d/.github/workflows/codeql.yml"
expect_fail "CodeQL push branch that excludes master" "$d"
d="$(copy)"; yq -i '.on = {"schedule": [{"cron": "0 0 31 2 *"}]}' "$d/.github/workflows/codeql.yml"
expect_fail "CodeQL schedule date that never comes" "$d"
d="$(copy)"; yq -i '.jobs.skipped = {"runs-on":"ubuntu-latest","if":"false","steps":[{"run":"true"}]} | .jobs."java-kotlin".needs = ["skipped"]' "$d/.github/workflows/codeql.yml"
expect_fail "CodeQL job waiting on a skipped job" "$d"

echo "check-supply-chain tests passed"
