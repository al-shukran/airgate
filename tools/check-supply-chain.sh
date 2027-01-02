#!/usr/bin/env bash
# Supply-chain guard for the build: fails when a CI action is not pinned to a
# full commit SHA, when the Gradle wrapper has no distribution checksum, or when
# dependency verification metadata or the buildSrc dependency lock is missing or
# repeats a component, when a workflow runs sdkmanager itself instead of tools/install-sdk-packages.sh or boots an
# emulator without verifying the packages first, or when the Robolectric jars are not test inputs.
# Also fails when dependency verification is lowered from strict (property, start flag, build code, init script,
# metadata rewrite, trusted artifacts, ignored keys) or a dependency lock is missing, when CI can skip a change or has
# no gate job, when CI does not run this guard, the unit tests or the release audit, when a required command is only
# text in a step or runs with a shell, working-directory or defaults override, when the gate job does not run its
# result check, when any job holding an environment or contents: write skips the release rules, when a token sits in
# workflow or release-job env, when the release audit runs after publishing or a build follows it, when a job holding
# release secrets does not wait for CI or does not check the signer against the previous release certificate, and when
# no CodeQL job builds and uploads Java/Kotlin results on a runnable schedule or push to master without a skipped job.
# Usage: tools/check-supply-chain.sh [repo-root]
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
fail=0

# Trim leading and trailing whitespace, including newlines.
trim() {
  local t="$1"
  t="${t#"${t%%[![:space:]]*}"}"
  t="${t%"${t##*[![:space:]]}"}"
  printf '%s' "$t"
}

# Top-level simple commands of a step run script, one per line. A line starting
# with @@BAD@@ reports a construct that can skip, hide or mask a command: a
# here-document, a function definition, set +e, trap/exec, cd, a PATH assignment
# or an exit without a failing status.
top_level_commands() {
  awk '
BEGIN { SQ = sprintf("%c", 39); DQ = "\"" }
{ s = s $0 "\n" }
END {
  n = length(s)
  level = 0; qs[0] = ""; bts[0] = 0
  depth = 0; line = ""; masked = ""; multiline = 0
  heredoc = 0; funcdef = 0
  got_set_e = 0; got_trap = 0; got_exec = 0; got_cd = 0; got_path = 0; got_exit = 0
  prevraw = ""
  i = 1
  while (i <= n) {
    c = substr(s, i, 1)
    q = qs[level]
    if (q == SQ) {
      if (c == SQ) qs[level] = ""
      line = line c; masked = masked "_"
      if (c == "\n") multiline = 1
      prevraw = c; i++; continue
    }
    if (q == DQ) {
      if (c == "\\") {
        nx = (i < n) ? substr(s, i + 1, 1) : ""
        if (nx == "\n") { prevraw = nx; i += 2; continue }
        line = line c nx; masked = masked "__"; prevraw = nx; i += 2; continue
      }
      if (c == DQ) { qs[level] = ""; line = line c; masked = masked "_"; prevraw = c; i++; continue }
      if (c == "$" && substr(s, i + 1, 1) == "(") {
        if (substr(s, i + 2, 1) == "(") {
          line = line "$(("; masked = masked "___"; level += 2; qs[level] = ""; bts[level] = 0; i += 3
        } else {
          line = line "$("; masked = masked "__"; level += 1; qs[level] = ""; bts[level] = 0; i += 2
        }
        prevraw = "("; continue
      }
      line = line c; masked = masked "_"
      if (c == "\n") multiline = 1
      prevraw = c; i++; continue
    }
    if (bts[level]) {
      if (c == "`") bts[level] = 0
      line = line c; masked = masked "_"
      if (c == "\n") multiline = 1
      prevraw = c; i++; continue
    }
    if (c == SQ) { qs[level] = SQ; line = line c; masked = masked "_"; prevraw = c; i++; continue }
    if (c == DQ) { qs[level] = DQ; line = line c; masked = masked "_"; prevraw = c; i++; continue }
    if (c == "`") { bts[level] = 1; line = line c; masked = masked "_"; prevraw = c; i++; continue }
    if (c == "\\") {
      nx = (i < n) ? substr(s, i + 1, 1) : ""
      if (nx == "\n") { prevraw = nx; i += 2; continue }
      if (nx != "") { line = line c nx; masked = masked "__"; prevraw = nx; i += 2; continue }
      line = line c; masked = masked "_"; prevraw = c; i++; continue
    }
    if (c == "$" && substr(s, i + 1, 1) == "(") {
      if (substr(s, i + 2, 1) == "(") {
        line = line "$(("; masked = masked "___"; level += 2; qs[level] = ""; bts[level] = 0; i += 3
      } else {
        line = line "$("; masked = masked "__"; level += 1; qs[level] = ""; bts[level] = 0; i += 2
      }
      prevraw = "("; continue
    }
    if (c == "$" && substr(s, i + 1, 1) == "{") {
      line = line "${"; masked = masked "__"; prevraw = "{"; i += 2
      while (i <= n) {
        c2 = substr(s, i, 1)
        line = line c2; masked = masked "_"
        if (c2 == "}") break
        if (c2 == "\n") multiline = 1
        i++
      }
      prevraw = c2; i++; continue
    }
    if (c == ")" && level > 0) {
      qs[level] = ""; bts[level] = 0; level--
      line = line c; masked = masked "_"; prevraw = c; i++; continue
    }
    if (level > 0) {
      line = line c; masked = masked "_"
      if (c == "\n") multiline = 1
      prevraw = c; i++; continue
    }
    if (c == "#" && (prevraw == "" || prevraw ~ /[ \t\n;|&(]/)) {
      while (i <= n && substr(s, i, 1) != "\n") i++
      continue
    }
    if (c == "<" && substr(s, i + 1, 1) == "<" && substr(s, i + 2, 1) != "<" && prevraw != "<") heredoc = 1
    if (c == "\n") {
      flush()
      prevraw = c; i++; continue
    }
    line = line c; masked = masked c
    prevraw = c; i++
  }
  flush()
  if (heredoc) print "@@BAD@@ here-document"
  if (funcdef) print "@@BAD@@ function definition"
  if (got_set_e) print "@@BAD@@ set +e"
  if (got_trap) print "@@BAD@@ trap"
  if (got_exec) print "@@BAD@@ exec"
  if (got_cd) print "@@BAD@@ cd"
  if (got_path) print "@@BAD@@ PATH assignment"
  if (got_exit) print "@@BAD@@ exit without a failing status"
}

function flush(   t, m, tm, tok, k, ntok, sdepth, simple, j, ch, nx, bopen, bclose, popen, pclose, kopen, kclose) {
  if (line == "") { line = ""; masked = ""; multiline = 0; return }
  t = line
  sub(/^[ \t\n]+/, "", t); sub(/[ \t\n]+$/, "", t)
  m = masked
  sub(/^[ \t]+/, "", m); sub(/[ \t]+$/, "", m)
  if (t != "") {
    if (m ~ /(^|[ \t;|&({])trap([ \t;|&)}]|$)/) got_trap = 1
    if (m ~ /(^|[ \t;|&({])exec([ \t;|&)}]|$)/) got_exec = 1
    if (m ~ /(^|[ \t;|&({])(cd|pushd|popd)([ \t;|&)}]|$)/) got_cd = 1
    if (m ~ /(^|[ \t;|&({])PATH=/) got_path = 1
    if (m ~ /(^|[ \t;|&({])set[ \t]+[+]e([ \t;|&)}]|$)/) got_set_e = 1
    if (m ~ /(^|[ \t;|&({])set[ \t]+[+]o[ \t]+errexit([ \t;|&)}]|$)/) got_set_e = 1
    if (m ~ /(^|[ \t;|&({])(function[ \t]+[A-Za-z_]|[A-Za-z_][A-Za-z0-9_]*[ \t]*\([ \t]*\))/) funcdef = 1

    sdepth = depth
    simple = (!multiline && sdepth == 0)
    if (simple) {
      for (j = 1; j <= length(m); j++) {
        ch = substr(m, j, 1)
        if (ch == ";" || ch == "|" || ch == "(" || ch == ")" || ch == "{" || ch == "}") { simple = 0; break }
        if (ch == "&") {
          nx = substr(m, j + 1, 1)
          if (nx != ">" && substr(m, j - 1, 1) != ">") { simple = 0; break }
        }
      }
    }
    if (simple && t !~ /^[ \t]*(if|then|else|elif|fi|for|while|until|do|done|case|esac|function|select|!)([ \t]|$)/) {
      print t
    }
    tm = m
    gsub(/[^A-Za-z0-9_]+/, " ", tm)
    ntok = split(tm, tok, " ")
    kopen = 0; kclose = 0
    for (k = 1; k <= ntok; k++) {
      if (tok[k] == "exit" && (k == ntok || tok[k + 1] !~ /^[0-9]*[1-9][0-9]*$/)) got_exit = 1
      if (tok[k] == "if" || tok[k] == "for" || tok[k] == "while" || tok[k] == "until" || tok[k] == "select" || tok[k] == "case") kopen++
      if (tok[k] == "fi" || tok[k] == "done" || tok[k] == "esac") kclose++
    }
    bopen = 0; bclose = 0; popen = 0; pclose = 0
    for (j = 1; j <= length(m); j++) {
      ch = substr(m, j, 1)
      if (ch == "{") bopen++
      if (ch == "}") bclose++
      if (ch == "(") popen++
      if (ch == ")") pclose++
    }
    depth = depth + kopen - kclose + bopen - bclose + popen - pclose
    if (depth < 0) depth = 0
  }
  line = ""; masked = ""; multiline = 0
}
'
}

# True when the env map passed as JSON or YAML names a token or references github.token.
env_has_token() {
  local out
  out="$(printf '%s\n' "$1" | yq '([keys[] | select(test("^(GH_TOKEN|GITHUB_TOKEN)$"))] | length > 0) or ([to_entries[] | select((.value | tag) == "!!str" and (.value | test("github[.]token|secrets[.][A-Za-z0-9_]*TOKEN")))] | length > 0)')" || return 1
  [[ "$out" == true ]]
}

if printf '' | base64 -d >/dev/null 2>&1; then
  b64_flag=-d
else
  b64_flag=-D
fi

# One line per workflow step:
# job|job_bad|wf_ok|index|step_bad|id|expected_cert_env|results_env|uses|languages|build_mode|upload|run_base64
dump_steps() {
  yq -r '
    .defaults as $wd |
    .jobs | to_entries | .[] | .key as $job | .value as $j |
    ($j.steps // []) | to_entries | .[] |
    [ $job,
      (($j | (has("if") or has("continue-on-error") or has("defaults"))) | tostring),
      (($wd // null) == null | tostring),
      (.key | tostring),
      ((.value | (has("if") or has("continue-on-error") or has("shell") or has("working-directory"))) | tostring),
      (.value.id // ""),
      (.value.env.EXPECTED_CERT_SHA256 // ""),
      (.value.env.RESULTS // ""),
      (.value.uses // ""),
      ((.value.with.languages // "") | tostring),
      ((.value.with."build-mode" // "") | tostring),
      ((.value.with.upload // "") | tostring),
      ((.value.run // "") | @base64)
    ] | map(tostring) | join("|")
  ' "$1"
}

decode_run() {
  printf '%s' "$1" | base64 "$b64_flag"
}

# Print the values of one cron field, or return 1 when it is malformed.
cron_values() {
  local field="$1" min="$2" max="$3" part range step a b v
  local IFS=',' parts=()
  read -r -a parts <<<"$field"
  for part in "${parts[@]}"; do
    step=1
    if [[ "$part" == */* ]]; then
      range="${part%%/*}"
      step="${part#*/}"
      [[ "$step" =~ ^[0-9]+$ && "$step" -gt 0 ]] || return 1
    else
      range="$part"
    fi
    if [[ "$range" == "*" ]]; then
      a=$min; b=$max
    elif [[ "$range" == *-* ]]; then
      a="${range%%-*}"; b="${range#*-}"
      [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || return 1
    else
      [[ "$range" =~ ^[0-9]+$ ]] || return 1
      a="$range"; b="$range"
    fi
    ((a >= min && b <= max && a <= b)) || return 1
    for ((v = a; v <= b; v += step)); do printf '%s\n' "$v"; done
  done
  return 0
}

# True when a five-field cron expression can fire on at least one real date.
cron_runs() {
  local cron="$1" min hr dom mon dow extra
  read -r min hr dom mon dow extra <<<"$cron"
  [[ -n "$min" && -n "$hr" && -n "$dom" && -n "$mon" && -n "$dow" && -z "$extra" ]] || return 1
  local minutes hours doms mons dows m d max
  minutes="$(cron_values "$min" 0 59)" || return 1
  hours="$(cron_values "$hr" 0 23)" || return 1
  doms="$(cron_values "$dom" 1 31)" || return 1
  mons="$(cron_values "$mon" 1 12)" || return 1
  dows="$(cron_values "$dow" 0 7)" || return 1
  [[ -n "$minutes" && -n "$hours" && -n "$doms" && -n "$mons" && -n "$dows" ]] || return 1
  if [[ "$dom" == "*" || "$dow" != "*" ]]; then
    return 0
  fi
  for m in $mons; do
    case "$m" in
      1|3|5|7|8|10|12) max=31 ;;
      4|6|9|11) max=30 ;;
      2) max=29 ;;
    esac
    for d in $doms; do
      ((d <= max)) && return 0
    done
  done
  return 1
}

# Workflows plus every local composite action they reach.
shopt -s nullglob
workflows=("$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml)
files=("${workflows[@]}")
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

# CI must run on every change, so its gate job always reports, and the gate must wait for every other job and
# fail unless every result is success.
ci="$root/.github/workflows/ci.yml"
gate_env="\${{ join(needs.*.result, ' ') }}"
gate_script='echo "job results: $RESULTS"
for result in $RESULTS; do
  [ "$result" = success ] || exit 1
done'
if [[ "$(yq '(.on | has("pull_request")) and (.on | has("workflow_call")) and
  ([.on[] | select(tag == "!!map") | (has("paths") or has("paths-ignore"))] | any | not) and
  (.jobs."ci-ok".if == "always()") and
  (.jobs."ci-ok" | has("continue-on-error") | not) and
  (.jobs."ci-ok" | has("defaults") | not) and
  ((.defaults // null) == null) and
  ([.jobs | keys | .[] | select(. != "ci-ok")] | sort | join(",")) == ([.jobs."ci-ok".needs[]] | sort | join(","))' "$ci")" != true ]]; then
  echo "ci.yml can skip a change, is not callable, or its ci-ok gate does not wait for every job"
  fail=1
fi
ci_dump="$(dump_steps "$ci")"
gate_ok=0
while IFS='|' read -r rjob job_bad wf_ok idx step_bad sid aud_env results uses langs bmode upload b64run; do
  [[ "$rjob" == "ci-ok" && "$step_bad" != true && -n "$b64run" ]] || continue
  srun="$(decode_run "$b64run")"
  if [[ "$results" == "$gate_env" && "$(trim "$srun")" == "$gate_script" ]]; then
    gate_ok=1
  fi
done <<<"$ci_dump"
if [[ "$gate_ok" -ne 1 ]]; then
  echo "ci.yml: the ci-ok gate step does not fail unless every job succeeded, or may be skipped or ignored"
  fail=1
fi

# CI runs this guard, the unit tests and the release audit. A step counts only when it cannot be skipped or ignored,
# has no shell or working-directory override, no defaults, and runs the command as a complete top-level command of
# its run, not as text that a shell construct can hide, skip or mask.
required_ci=(
  'tools/check-supply-chain\.sh'
  '\./gradlew :buildSrc:test :app:testDebugUnitTest'
  'make verify-release SDK="\$ANDROID_HOME" BUILD_TOOLS="\$ANDROID_HOME/build-tools/[0-9.]+"'
)
found_ci=(0 0 0)
if [[ "$(yq '(.defaults // null) == null' "$ci")" != true ]]; then
  echo "ci.yml sets defaults that change how its required steps run"
  fail=1
fi
ci_jobs="$(yq -r '.jobs | keys | .[]' "$ci")"
while IFS= read -r job; do
  [[ -z "$job" ]] && continue
  while IFS='|' read -r rjob job_bad wf_ok idx step_bad sid aud_env results uses langs bmode upload b64run; do
    [[ "$rjob" == "$job" ]] || continue
    [[ "$job_bad" == true || "$wf_ok" == false || "$step_bad" == true || -z "$b64run" ]] && continue
    run="$(decode_run "$b64run")"
    parsed="$(top_level_commands <<<"$run")"
    grep -q '^@@BAD@@' <<<"$parsed" && continue
    for r in 0 1 2; do
      if [[ "${found_ci[r]}" -eq 0 ]] && grep -Exq "${required_ci[r]}" <<<"$parsed"; then
        found_ci[r]=1
      fi
    done
  done <<<"$ci_dump"
done <<<"$ci_jobs"
for r in 0 1 2; do
  if [[ "${found_ci[r]}" -ne 1 ]]; then
    echo "ci.yml does not run as a complete command of its own step, or may skip, ignore or hide: ${required_ci[r]//\\/}"
    fail=1
  fi
done

# Every job in every workflow that holds an environment or can write repository contents follows the release rules:
# it waits for a job that runs ci.yml on the tagged commit, has no skip condition or defaults, reads the previous
# release certificate before the audit, runs the audit as its whole step, and publishes only after it with no
# build in between. A token may not sit in workflow or release-job env.
release_file="$root/.github/workflows/release.yml"
if [[ ! -f "$release_file" ]] || [[ "$(yq '[.jobs[] | select(has("environment"))] | length' "$release_file" 2>/dev/null || echo 0)" -eq 0 ]]; then
  echo "release.yml: no job has a release environment"
  fail=1
fi
release_audit='make verify-release SDK="$ANDROID_HOME" BUILD_TOOLS="$BUILD_TOOLS" EXPECTED_CERT_SHA256="$EXPECTED_CERT_SHA256"'
expected_audit_env='${{ steps.previous.outputs.cert }}'
build_re='(^|[[:space:];|&(])(\./)?gradlew?([[:space:]]|$)|(^|[[:space:];|&(])make([[:space:]]|$)'
publish_re='(^|[[:space:];|&(])gh[[:space:]]+release[[:space:]]+(create|edit)([[:space:]]|$)'
for wf in "${workflows[@]}"; do
  name="${wf#"$root"/}"
  if env_has_token "$(yq -o=json '.env // {}' "$wf")"; then
    echo "$name: a token is set in workflow env"
    fail=1
  fi
  release_jobs="$(yq '.permissions as $wp | .jobs | to_entries | .[] | select((.value | has("environment")) or (if (.value | has("permissions")) then ((.value.permissions == "write-all") or (((.value.permissions | tag) == "!!map") and (.value.permissions.contents == "write"))) else (($wp == "write-all") or (((($wp | tag) == "!!map") and ($wp.contents == "write")))) end)) | .key' "$wf")"
  [[ -z "$release_jobs" ]] && continue
  ci_jobs=" $(yq '.jobs | to_entries | .[] | select(.value.uses == "./.github/workflows/ci.yml") | .key' "$wf" | tr '\n' ' ')"
  wf_dump="$(dump_steps "$wf")"
  while IFS= read -r job; do
    [[ -z "$job" ]] && continue
    if env_has_token "$(job="$job" yq -o=json '.jobs[strenv(job)].env // {}' "$wf")"; then
      echo "$name: job $job sets a token in its env"
      fail=1
    fi
    gated=0
    while IFS= read -r need; do
      [[ -n "$need" && "$ci_jobs" == *" $need "* ]] && gated=1
    done < <(job="$job" yq '[.jobs[strenv(job)].needs] | flatten | .[] | select(. != null)' "$wf")
    if [[ "$gated" -ne 1 ]] || [[ "$(job="$job" yq '.jobs[strenv(job)].if // ""' "$wf")" != "" ]]; then
      echo "$name: job $job holds release secrets or can write contents without waiting for CI on the tagged commit"
      fail=1
    fi
    prev_idx=-1; audit_idx=-1; publish_idx=-1
    previous_run=""; audit_run=""; run_by_idx=()
    while IFS='|' read -r rjob jbad wf_ok idx step_bad sid aud_env results uses langs bmode upload b64run; do
      [[ "$rjob" == "$job" ]] || continue
      [[ -n "$b64run" ]] || continue
      run="$(decode_run "$b64run")"
      run_by_idx[idx]="$run"
      if [[ "$publish_idx" -lt 0 ]]; then
        if grep -Eq "$publish_re" <<<"$run"; then
          publish_idx=$idx
        else
          parsed_pub="$(top_level_commands <<<"$run")"
          if grep -Eq "$publish_re" <<<"$parsed_pub"; then
            publish_idx=$idx
          fi
        fi
      fi
      [[ "$jbad" == true || "$wf_ok" == false || "$step_bad" == true ]] && continue
      if [[ "$sid" == "previous" && "$prev_idx" -lt 0 ]]; then
        prev_idx=$idx; previous_run="$run"
      fi
      if [[ "$aud_env" == "$expected_audit_env" && "$audit_idx" -lt 0 ]]; then
        audit_idx=$idx; audit_run="$run"
      fi
    done <<<"$wf_dump"
    parsed_prev="$(top_level_commands <<<"$previous_run")"
    parsed_audit="$(top_level_commands <<<"$audit_run")"
    previous_ok=0
    if [[ "$prev_idx" -ge 0 && "$audit_idx" -ge 0 && "$prev_idx" -lt "$audit_idx" ]] &&
      ! grep -q '^@@BAD@@' <<<"$parsed_prev" &&
      grep -Eq '^gh release download "\$prev" ' <<<"$parsed_prev" &&
      grep -Fxq 'echo "cert=$certs" >>"$GITHUB_OUTPUT"' <<<"$parsed_prev"; then
      previous_ok=1
    fi
    if [[ "$previous_ok" -ne 1 ]]; then
      echo "$name: job $job does not read the previous release certificate before the release audit"
      fail=1
    fi
    if [[ "$audit_idx" -lt 0 ]] || grep -q '^@@BAD@@' <<<"$parsed_audit" || [[ "$(trim "$audit_run")" != "$release_audit" ]]; then
      echo "$name: job $job does not run make verify-release against the previous release certificate"
      fail=1
    fi
    if [[ "$publish_idx" -ge 0 ]]; then
      if [[ "$audit_idx" -lt 0 || "$audit_idx" -ge "$publish_idx" ]]; then
        echo "$name: job $job publishes the release before the release audit"
        fail=1
      else
        for ((s = audit_idx + 1; s <= publish_idx; s++)); do
          run="${run_by_idx[s]:-}"
          parsed_between="$(top_level_commands <<<"$run")"
          if grep -Eq "$build_re" <<<"$run"$'\n'"$parsed_between"; then
            echo "$name: job $job builds after the release audit and before publishing"
            fail=1
            break
          fi
        done
      fi
    fi
  done <<<"$release_jobs"
done

# Kotlin is only scanned when CodeQL watches a real build of it, on a runnable schedule or a push that selects
# master without path filters, uploads its results, and does not wait on a skipped job.
codeql=0
for wf in "${workflows[@]}"; do
  grep -q 'github/codeql-action/analyze@' "$wf" || continue
  on_tag="$(yq '(.on | tag)' "$wf" 2>/dev/null || echo "")"
  schedule_ok=0
  if [[ "$on_tag" == "!!map" ]]; then
    crons="$(yq -r '.on.schedule // [] | .[] | .cron // ""' "$wf")"
    while IFS= read -r cron; do
      [[ -n "$cron" && "$schedule_ok" -eq 0 ]] || continue
      if cron_runs "$cron"; then schedule_ok=1; fi
    done <<<"$crons"
  fi
  push_ok=0
  if [[ "$on_tag" == "!!map" && "$(yq '.on | has("push")' "$wf")" == true ]]; then
    if [[ "$(yq '.on.push | type' "$wf")" == "!!map" ]] && [[ "$(yq '.on.push | (has("paths") or has("paths-ignore"))' "$wf")" == true ]]; then
      push_ok=0
    else
      selected=1
      if [[ "$(yq '.on.push | type' "$wf")" == "!!map" && "$(yq '.on.push | has("branches")' "$wf")" == true ]]; then
        selected=0
        while IFS= read -r pat; do
          [[ -z "$pat" ]] && continue
          if [[ "$pat" == !* ]]; then
            # shellcheck disable=SC2053
            if [[ "master" == ${pat#!} ]]; then selected=0; fi
          else
            # shellcheck disable=SC2053
            if [[ "master" == $pat ]]; then selected=1; fi
          fi
        done <<<"$(yq -r '.on.push.branches // [] | .[]' "$wf")"
      fi
      if [[ "$selected" -eq 1 && "$(yq '.on.push | type' "$wf")" == "!!map" ]]; then
        while IFS= read -r pat; do
          [[ -z "$pat" ]] && continue
          # shellcheck disable=SC2053
          if [[ "master" == ${pat#!} ]]; then selected=0; fi
        done <<<"$(yq -r '.on.push."branches-ignore" // [] | .[]' "$wf")"
      fi
      push_ok=$selected
    fi
  elif [[ "$on_tag" == "!!str" && "$(yq -r '.on' "$wf")" == "push" ]]; then
    push_ok=1
  elif [[ "$(yq '(.on | tag) == "!!seq" and (.on | any_c(. == "push"))' "$wf")" == true ]]; then
    push_ok=1
  fi
  if [[ "$schedule_ok" -ne 1 && "$push_ok" -ne 1 ]]; then
    continue
  fi
  codeql_dump="$(dump_steps "$wf")"
  codeql_jobs="$(yq -r '.jobs | keys | .[]' "$wf")"
  while IFS= read -r job; do
    [[ -z "$job" ]] && continue
    [[ "$codeql" -eq 1 ]] && continue
    needs_ok=1
    visited=" "
    todo="$(job="$job" yq -r '.jobs[strenv(job)].needs // [] | if tag == "!!seq" then .[] else . end' "$wf")"
    while [[ -n "${todo//[[:space:]]/}" ]]; do
      need="${todo%%$'\n'*}"
      if [[ "$todo" == *$'\n'* ]]; then todo="${todo#*$'\n'}"; else todo=""; fi
      [[ -z "$need" ]] && continue
      case "$visited" in *" $need "*) continue ;; esac
      visited="$visited$need "
      if [[ "$(need="$need" yq '.jobs[strenv(need)] == null' "$wf")" == true ]] ||
        [[ "$(need="$need" yq '.jobs[strenv(need)] | (has("if") or has("continue-on-error"))' "$wf")" == true ]]; then
        needs_ok=0
        break
      fi
      more="$(need="$need" yq -r '.jobs[strenv(need)].needs // [] | if tag == "!!seq" then .[] else . end' "$wf")"
      [[ -n "$more" ]] && todo="$todo"$'\n'"$more"
    done
    [[ "$needs_ok" -ne 1 ]] && continue
    has_init=0; has_build=0; has_analyze=0
    while IFS='|' read -r rjob jbad wf_ok idx step_bad sid aud_env results uses langs bmode upload b64run; do
      [[ "$rjob" == "$job" ]] || continue
      [[ "$jbad" == true || "$wf_ok" == false || "$step_bad" == true ]] && continue
      case "$uses" in
        github/codeql-action/init@*)
          if [[ "$langs" == "java-kotlin" && "$bmode" == "manual" ]]; then has_init=1; fi
          ;;
        github/codeql-action/analyze@*)
          if [[ -z "$upload" || "$upload" == "always" || "$upload" == "true" ]]; then has_analyze=1; fi
          ;;
      esac
      if [[ "$has_build" -eq 0 && -n "$b64run" ]]; then
        run="$(decode_run "$b64run")"
        parsed="$(top_level_commands <<<"$run")"
        if ! grep -q '^@@BAD@@' <<<"$parsed" && grep -Eq '(^|[[:space:]])(\./)?gradlew?[[:space:]].*assemble' <<<"$parsed"; then
          has_build=1
        fi
      fi
    done <<<"$codeql_dump"
    if [[ "$has_init" -eq 1 && "$has_build" -eq 1 && "$has_analyze" -eq 1 ]]; then
      codeql=1
    fi
  done <<<"$codeql_jobs"
done
if [[ "$codeql" -ne 1 ]]; then
  echo "no CodeQL workflow analyzes java-kotlin with a manual build, uploads its results, on a runnable schedule or a push to master, without a skipped job"
  fail=1
fi

if [[ "$fail" -ne 0 ]]; then
  echo "supply-chain check FAILED"
  exit 1
fi
echo "supply-chain check passed"
