# Airgate Defensive Audit Playbook

Repeatable checklist for a defensive audit of Airgate. Every check reads something that already exists: a test result, a guard, a scanner log, a setting, a diff or a line of code. Nothing in this file attacks Airgate. The revision history is at the end.

## 1. Purpose

Airgate is an offline watchdog for a dedicated Android phone that holds crypto keys. It watches the radios, USB, the clock and the system settings. After a breach it raises an alarm, counts a point, and at the limit it erases the phone. It has no network permission. Its Device Owner rights come from the Dhizuku app.

The audit answers one question: **which protections against a missed breach, a wrong wipe and a weakened watchdog are shown to be in place at this commit, which are not, and which did nobody check?**

A person or an agent session can run this file. It needs a clone of the repository with all tags, `git`, `awk`, `sed`, `yq`, and `gh` with a login. Some settings can be read only by a repository administrator.

A Test row names test classes: `WipeModeTest` is `app/src/test/java/com/airgate/engine/WipeModeTest.kt`. A class whose name ends in `InstrumentedTest` runs on the emulator, every other class on the JVM. `files_of <name>` (4.3) prints the path. A path that starts with a package folder, such as `engine/ThreatEngine.kt`, is under `app/src/main/java/com/airgate/`.

## 2. Rules

| Rule | Requirement |
|---|---|
| No attack | No exploit, attack run, proof of concept, crafted attack input or new fuzz run. A fail needs no reproduction: the output of the check is the evidence. |
| Fixed checks | The checks are the rows of section 5. Nobody adds, drops or rewords a check during a run. A missing check goes into the report under Proposed Checks and enters this file through a pull request. |
| Read-only | No commit, push, tag, workflow run or setting change. Builds and tests run in a separate clean worktree. |
| Secrets | Never open, request, print or copy a signing key, a keystore, a PIN or a CI secret. Secrets are checked by name only. |
| Phones | No phone and no emulator. The audit installs nothing and never sends a wipe, a lock or a policy command. |
| Results | Results stay outside the repository. |
| Disclosure | A fail that may be a vulnerability goes through the private report form in the Security tab of this repository. It appears in no issue, pull request, commit message, branch name or test before a release fixes it. |
| Stop | A question that only an attack, a phone, the Dhizuku app or a live service could answer is `not checked`. Record it and go on. |

## 3. Results and Evidence

### 3.1 The Three Results

| Result | When |
|---|---|
| `pass` | The check ran to its end at `COMMIT`, what its row states holds, and the evidence is recorded. |
| `fail` | The check ran to its end at `COMMIT`, and what its row states does not hold. |
| `not checked` | Everything else: the check was not run, stopped with an error or a time limit, lacked a tool or a permission, could not find the place it names, has a result from another commit (4.2), got different answers from two readers, or does not apply. The report gives the reason. |

- No other word is used. `not checked` never counts as a pass, and a report always shows its number next to the passes.
- An area passes only when every check in it passes. One fail makes the area fail. Any other area is `not checked`. A critical path (6.2) follows the same rule.
- A pass shows what the row states and nothing more (section 7).

### 3.2 Evidence by Kind

| Kind | Where the answer comes from | Evidence to record | Passes when |
|---|---|---|---|
| Test | Test classes of this repository, as run by CI | The run ID, its commit, and the lines that `tests_in` prints (4.3) | Every named class has at least one test, and TST-01, TST-02 and, for an emulator class, TST-03 pass |
| Guard | A script, a scanner, a CI job or a search | The command, its exit code, and its last line or full output | It exits 0, or prints what the row states |
| Setting | The GitHub API | The API path, the field, its value and the time | The field has the value the row states |
| Diff | What changed from `BASE` to `COMMIT` | The command, the number of lines, and one verdict per line with the pull request that explains it | Every line is explained |
| Review | A closed question about a named place in the code | One `file:line` per answer | The answer is yes for every place the question covers |

Review answers come from the code, not from its comments. In the areas DET, WIP, STO, PIN and DPC a second reader answers each question without seeing the first answer.

## 4. Running the Audit

### 4.1 Inputs

| Input | Required | Meaning |
|---|---|---|
| `COMMIT` | Yes | Full SHA of the commit under audit, on `origin/master`. Take the head commit of the newest successful run of `ci.yml`: `gh run list --workflow ci.yml --branch master --event push --status success --limit 1 --json headSha,databaseId`. |
| `BASE` | Yes | `COMMIT` of the last audit made with this file. On the first run, the commit of the newest release tag. |
| `RUN_DATE` | Yes | `yyyy-mm-dd`. |
| `REPORT_DIR` | Yes | A directory outside the repository. |
| `AREAS` | No | Area codes from section 5. Default: all. An area left out is reported as `not checked`. |

### 4.2 Evidence Runs

CI has already run the tests and the scanners. The checks read those runs; nobody starts one for the audit.

| Run | Workflow | What it shows |
|---|---|---|
| R1 | `ci.yml` | Job `Unit tests · lint · build`: the supply-chain checks, the unit tests, lint, the debug build and the audit of a release build. Job `Instrumented tests (emulator)`: the tests on an Android 15 emulator. Job `CI passed`: both succeeded. |
| R2 | `codeql.yml` | CodeQL for the Kotlin code from a real build, for the workflows and for Python. |
| R3 | `release.yml` | The newest release: CI on the tagged commit, the signed build, its checks and the publication. |

`run_of <workflow>` prints the finished runs on `COMMIT`, the newest first: ID, event and result. R1 and R2 run on every push to `master`, whatever changed. No output means that no run covers `COMMIT`, and every check that reads that run is `not checked`. R3 belongs to the newest tag, not to `COMMIT`.

```bash
run_of() {
  gh run list --workflow "$1" --branch master --commit "$COMMIT" --status completed --limit 5 \
    --json databaseId,event,conclusion --jq '.[] | [.databaseId, .event, .conclusion] | @tsv'
}
steps_of() {  # steps_of <run id>: job, step and result.
  gh run view "$1" --json jobs --jq '.jobs[] | .name as $job | .steps[] | [$job, .name, .conclusion] | @tsv'
}
```

- A skipped or cancelled job or step did not run.
- The log that TST-01 and TST-03 read: `gh run view <id> --log > "$REPORT_DIR/R1.log"`.
- A log is deleted after some months. A check whose log is gone is `not checked`.

### 4.3 Reading Test Results

The log of R1 does not name the tests that passed. Three facts together replace the names: the test task succeeded, and Gradle fails it when one test fails (TST-01, TST-03); no test can be skipped or left out (TST-02); the class of the row exists and has tests. `tests_in <class>...` shows the third fact. It prints one line for each class: its number of tests at `COMMIT`, and where they run.

```bash
files_of() { git ls-tree -r --name-only "$COMMIT" -- app/src/test app/src/androidTest buildSrc/src/test | grep "/$1\.kt$"; }
tests_in() {
  local n f
  for n in "$@"; do
    f="$(files_of "$n")"
    [ -n "$f" ] || { echo "$n: no such class"; continue; }
    echo "$n $(git show "$COMMIT:$f" | grep -cE '^ *@Test') $(case "$f" in (app/src/androidTest/*) echo emulator ;; (*) echo JVM ;; esac)"
  done
}
```

A line `> Task :buildSrc:test FROM-CACHE` in the log means that Gradle took the stored result of an earlier run with the same code and the same inputs. It counts, and the report records it.

### 4.4 Named Searches

Rows in section 5 name these searches. `s <name>` prints what a search finds at `COMMIT`. `grown <name>` prints only what `BASE` did not have. Both read Git objects and change nothing. The default scope is the code of the app and of the build: no test, no comment line, no import.

```bash
find_at() {  # find_at <commit> <name>
  local re; local -a in
  in=('app/src/main/*.kt' 'buildSrc/src/main/*.kt')
  case "$2" in
    wipe)        re='executeWipe\(|wipeDevice\(|wipeData\(' ;;
    receivers)   re='onReceive\(|registerReceiver\(' ;;
    stop)        re='stopService\(|stopSelf\(|disableSelf\(|[aA]larmManager\??\.cancel\(|cancelWipe|SafetyNetScheduler.*cancel|scheduler.*\.cancel\(' ;;
    wall)        re='currentTimeMillis\(' ;;
    crypto)      re='(Cipher|Mac|SecretKeyFactory|KeyGenerator|MessageDigest)\.getInstance' ;;
    random)      re='SecureRandom|Random\.|randomUUID|Math\.random' ;;
    compare)     re='MessageDigest\.isEqual|contentEquals' ;;
    pin)         re='(tryPin|checkPin|verifyPin)\(' ;;
    files)       re='getSharedPreferences\(|prefs\.edit|openFile(Out|In)put|(^|[^a-zA-Z.])File\(' ;;
    log)         re='Log\.[vdiwe]\(|println\(|printStackTrace' ;;
    windows)     re='FLAG_SECURE|: (ComponentActivity|Activity|AppCompatActivity)\(' ;;
    pending)     re='PendingIntent\.get|FLAG_(IM)?MUTABLE' ;;
    reflect)     re='Class\.forName|get(Declared)?(Method|Field)\(|isAccessible' ;;
    owner)       re='DevicePolicyManager|Dhizuku\.' ;;
    network)     re='java\.net|javax\.net|Socket\(|WebView|DownloadManager|okhttp|io\.ktor|permission\.INTERNET'; in+=(app/build.gradle.kts app/src/main/AndroidManifest.xml) ;;
    spawn)       re='Runtime\.getRuntime|ProcessBuilder' ;;
    swallow)     re='runCatching|catch \(' ;;
    simulate)    re='DryRunHarness\(|\.simulate[A-Z]' ;;
    debug-only)  re='BuildConfig\.DEBUG|FLAG_DEBUGGABLE|[iI]sDebuggable' ;;
    suppress)    re='@(file:)?Suppress(Lint)?\(|tools:ignore|lint-baseline|disable *[+=(]'; in+=('app/src/main/*.xml' app/build.gradle.kts) ;;
    skip)        re='@(Ignore|Disabled|SdkSuppress|RequiresDevice|FlakyTest)|[aA]ssum(e|ption)[A-Z.(]|excludeTest|ignoreFailures|notClass'; in=('app/src/test/*.kt' 'app/src/androidTest/*.kt' 'buildSrc/src/test/*.kt' '*.gradle.kts' Makefile .github/workflows) ;;
    workflows)   re='pull_request_target|issue_comment|workflow_run|workflow_call|permissions:|secrets[.:]|environment:|upload-artifact|gh release'; in=(.github/workflows) ;;
    event-text)  re='\$\{\{[^}]*(github\.event|github\.head_ref|inputs\.)'; in=(.github/workflows) ;;
    unpinned)    re='uses: +[^ .][^ @]*@[0-9a-f]{0,39}([^0-9a-f]|$)'; in=(.github/workflows) ;;
    *) echo "no search named $2" >&2; return 2 ;;
  esac
  git grep -nE "$re" "$1" -- "${in[@]}" | sed "s/^$1://" | awk '!/^[^:]*\.(kts?|xml):[0-9]+: *(\/\/|\/?\*|import |<!--)/'
  [ "${PIPESTATUS[0]}" -le 1 ]  # git grep exits 1 when nothing matches, and 2 or more on an error
}
s() { find_at "$COMMIT" "$1"; }
grown() { comm -13 <(find_at "$BASE" "$1" | sed -E 's/:[0-9]+:/:/' | sort -u) <(s "$1" | sed -E 's/:[0-9]+:/:/' | sort -u); }
```

## 5. Checks

Each row is one check. The third column states what must hold; for a Review row it is a question, and yes passes. A Test row names the classes for `tests_in`.

### 5.1 INV: The Commit and What Changed

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| INV-01 | Guard | `COMMIT` is on `master`, and the worktree is clean. | `git merge-base --is-ancestor "$COMMIT" origin/master` exits 0; `git status --porcelain` prints nothing |
| INV-02 | Guard | This file fits `COMMIT`: every path, test class, search and check ID exists. | The commands of section 9 print nothing |
| INV-03 | Diff | Every change since `BASE` came through a merged pull request. | `git log --first-parent --no-merges --format='%h %s' "$BASE..$COMMIT"` prints nothing |
| INV-04 | Guard | CI and CodeQL covered `COMMIT` and succeeded. | `run_of ci.yml` and `run_of codeql.yml` each print a line that ends in `success` |
| INV-05 | Diff | Every new line that a named search finds since `BASE` is explained. | `grown <name>` for each search in 4.4 |
| INV-06 | Diff | No suppression, pinned checksum or accepted gap changed without a reason in its pull request. | `grown suppress`; `git diff --stat "$BASE" "$COMMIT" -- gradle/verification-metadata.xml tools/sdk-packages.lock app/gradle.lockfile buildSrc/gradle.lockfile settings-gradle.lockfile` |
| INV-07 | Diff | No guard, workflow step or test gate was removed or weakened since `BASE`. | `git diff "$BASE" "$COMMIT" -- .github tools Makefile gradle.properties build.gradle.kts settings.gradle.kts app/build.gradle.kts buildSrc/build.gradle.kts gradle/wrapper/gradle-wrapper.properties` |

### 5.2 GOV: Repository and Release Settings

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| GOV-01 | Setting | Workflow tokens are read-only by default, and Actions cannot approve a pull request. | `gh api repos/:owner/:repo/actions/permissions/workflow`: `default_workflow_permissions` is `read`, `can_approve_pull_request_reviews` is `false` |
| GOV-02 | Setting | `master` takes no change without a pull request and a green `CI passed`, no force push and no deletion. | `gh api repos/:owner/:repo/rules/branches/master`: the types `pull_request`, `required_status_checks` (it names `CI passed`), `non_fast_forward` and `deletion` |
| GOV-03 | Setting | Nobody passes the rules of GOV-02 without a record. | `gh api repos/:owner/:repo/rulesets/<id>` for each ruleset of GOV-02: `enforcement` is `active`, and every entry of `bypass_actors` has a written reason |
| GOV-04 | Setting | A release tag cannot be moved or deleted. | `gh api repos/:owner/:repo/rulesets`, then the active tag ruleset by its ID: it covers `v*` with the rules `update`, `deletion` and `non_fast_forward` |
| GOV-05 | Setting | The `release` environment waits for a reviewer and takes only release tags. | `gh api repos/:owner/:repo/environments/release`: a rule of type `required_reviewers`; its `deployment-branch-policies` name only the tag pattern `v*` |
| GOV-06 | Setting | The signing key exists only in the `release` environment. | `gh secret list` names no signing key. Names only |
| GOV-07 | Setting | A published release cannot be changed. | `gh api repos/:owner/:repo/immutable-releases`: `enabled` is `true` |
| GOV-08 | Setting | Secret scanning and push protection are on. | `gh api repos/:owner/:repo`: `security_and_analysis.secret_scanning` and `secret_scanning_push_protection` are `enabled` |
| GOV-09 | Setting | A vulnerability can be reported in private, and `SECURITY.md` says how. | `gh api repos/:owner/:repo/private-vulnerability-reporting`: `enabled` is `true`; `SECURITY.md` |
| GOV-10 | Setting | Every open code scanning, secret scanning and Dependabot alert has a recorded decision. | The three alert lists. Counts and content go into the private report only |
| GOV-11 | Review | Does the code owners file in `.github/` cover every path? | The code owners file in `.github/` |

### 5.3 SCN: Guards and Scanners

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| SCN-01 | Guard | The supply-chain guard finds nothing, and its self-test still catches the planted defects. | R1 step `Supply-chain checks` succeeded; `tools/check-supply-chain-test.sh` and `tools/check-supply-chain.sh` exit 0 |
| SCN-02 | Guard | Android lint finds no error. | R1 step `Lint` succeeded |
| SCN-03 | Review | Does every line of search `suppress` name one place, and does its reason still hold? | Search `suppress` |
| SCN-04 | Guard | CodeQL analysed the Kotlin code of `COMMIT` from a real build, the workflows and the Python tools. | R2: both jobs succeeded |
| SCN-05 | Setting | Every dismissed code scanning alert has a written reason that still holds. | `gh api --paginate 'repos/:owner/:repo/code-scanning/alerts?state=dismissed'`: `dismissed_reason` and `dismissed_comment` of each alert |
| SCN-06 | Setting | GitHub knows the libraries of the build, so that it reports a known vulnerability in one. | `gh api repos/:owner/:repo/dependency-graph/sbom --jq '[.sbom.packages[].externalRefs[]?.referenceLocator] \| map(select(startswith("pkg:maven"))) \| length'` is not zero |

### 5.4 SUP: Supply Chain and Build Inputs

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| SUP-01 | Guard | Every library and plugin file has a checksum, and Gradle refuses one that differs. | SCN-01 passes; `gradle/verification-metadata.xml` sets `verify-metadata` to `true` and lists no trusted artifact |
| SUP-02 | Diff | Every added or changed library since `BASE` belongs to a version change that its pull request explains. | `git diff "$BASE" "$COMMIT" -- app/gradle.lockfile buildSrc/gradle.lockfile settings-gradle.lockfile gradle/libs.versions.toml gradle/verification-metadata.xml` |
| SUP-03 | Review | Do libraries come only from the Google repository and Maven Central, plugins also from the Gradle plugin portal, and can no module add a source? | `settings.gradle.kts` |
| SUP-04 | Guard | The Gradle wrapper is the published one, and its download has a checksum. | R1 log: `Gradle Wrapper jars are valid`; `grep -n '^distributionSha256Sum=' gradle/wrapper/gradle-wrapper.properties` prints one line |
| SUP-05 | Guard | Every action is pinned by commit. | Search `unpinned` prints nothing |
| SUP-06 | Guard | Every Android SDK package that CI installs has the checksum that was reviewed. | R1 step `Install Android SDK components (pinned checksums)` succeeded in both jobs; `tools/install-sdk-packages-test.sh` exits 0 |
| SUP-07 | Guard | No event text runs as a script. | Search `event-text` prints nothing; R2 job `Analyze workflows and Python` succeeded |
| SUP-08 | Review | Does no job with a write token or a secret run code of a pull request? | Search `workflows` |
| SUP-09 | Test | The Android jars that the unit tests load are verified like every other library and need no network. | `RobolectricOfflineTest` |
| SUP-10 | Review | Does the build code start only the `keytool` program, with a list of arguments? | Search `spawn` |

### 5.5 REL: Release Builds and Publication

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| REL-01 | Review | Does a release start only from a tag on `master` that matches the version, after CI ran on the tagged commit? | `.github/workflows/release.yml`: job `release` needs job `ci`, and its first step checks the tag |
| REL-02 | Review | Are the signing secrets read only by the job that names `environment: release`, and is the keystore removed before the first step that publishes? | `.github/workflows/release.yml` |
| REL-03 | Guard | The signed build takes nothing from a shared cache. | `grep -n 'cache-disabled: true' .github/workflows/release.yml` prints one line |
| REL-04 | Guard | The release APK has no network permission and one signer, equal to the pin in its own code. | R1 step `Release build audit (no INTERNET permission, pinned signer)` succeeded; it runs `tools/verify-release.sh` and `tools/verify-release-test.sh` |
| REL-05 | Guard | The release checks still refuse a wrong APK. | R1 step `Supply-chain checks` succeeded; `tools/verify-release-tools-test.sh` exits 0 |
| REL-06 | Guard | The two newest published releases have their published checksums and the same signer. | The commands below this table: each checksum line ends in `OK`, and both digests are equal |
| REL-07 | Guard | The release run of the newest tag passed every step. | `gh run list --workflow release.yml --limit 1 --json databaseId,headBranch`, then `steps_of <id>`: step `Check the tag matches the version and is on master`, step `Build the signed APK and verify it against the previous release certificate`, step `Remove the keystore` and step `Verify the uploaded assets, then publish` succeeded |
| REL-08 | Test | A release build without its own signing key stops, and the pin is the certificate of the key that signs. | `SigningPinTest` |

```bash
for tag in $(gh release list --exclude-drafts --limit 2 --json tagName --jq '.[].tagName'); do
  D="$(mktemp -d)"; gh release download "$tag" --dir "$D"
  (cd "$D" && shasum -a 256 -c SHA256SUMS)
  "$ANDROID_HOME/build-tools/36.0.0/apksigner" verify --print-certs "$D"/*.apk | grep 'certificate SHA-256 digest'
done
```

### 5.6 LIF: Life Cycle

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| LIF-01 | Test | The watchdog starts after a restart, at the first unlock and after an update, and no other broadcast starts it. | `BootReceiverTest`, `DirectBootManifestTest`, `LockedBootTest` |
| LIF-02 | Test | Before the first unlock a running countdown goes on, and only that. | `LockedBootTest`, `LockedCountdownServiceTest`, `LockedCountdownTest`, `DirectBootManifestTest` |
| LIF-03 | Test | While armed, the periodic check comes back after the process ends, and one failed step does not stop the others. | `AuditLoopTest`, `SafetyNetSchedulerTest`, `SafetyNetReceiverTest`, `SafetyNetSchedulerInstrumentedTest`, `WatchdogServiceInstrumentedTest` |
| LIF-04 | Test | When the right to set exact alarms comes back, the watchdog starts again. | `ScheduleExactAlarmReceiverTest` |
| LIF-05 | Test | The watchdog cannot be armed while a permission that it needs is missing. | `BluetoothArmingGateTest`, `ExactAlarmArmingGateTest`, `NotificationArmingGateTest`, `ArmingGateUiTest` |
| LIF-06 | Test | Enforcement and stored writes run on their own threads, in order. | `WatchdogServiceEnforcementTest`, `WatchdogReceiversOffMainThreadTest`, `ProtectedWritesOffMainThreadTest`, `ProtectedWritesMainActivityTest`, `ReadPathWritesOffMainThreadTest` |
| LIF-07 | Test | The blocks and the alarm end only after the pause is stored. What began during a pause is reported after arming. | `WatchdogDisarmTest`, `SafetyNetSchedulerTest`, `PausedSessionReplayTest` |
| LIF-08 | Review | Does every receiver of search `receivers` look at the action before it does anything else, or can only this app send to it? One `file:line` for each. | Search `receivers`; `app/src/main/AndroidManifest.xml` |
| LIF-09 | Review | Does every line of search `stop` run only after the stored settings say paused, or after the countdown it belongs to has ended? | Search `stop` |

### 5.7 DET: Detection

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| DET-01 | Test | A Wi-Fi radio that is on and a network with internet are reported, each once for each time they are on. | `NetworkDetectorTest`, `NetworkDetectorInstrumentedTest`, `WifiRadioLatchPauseTest` |
| DET-02 | Test | Airplane mode off, Bluetooth, NFC and the hotspot are reported, also when they were on before the start. | `RadioStateDetectorTest`, `HotspotNfcRadioTest`, `RadioLatchPauseTest`, `RadioStateDetectorInstrumentedTest` |
| DET-03 | Test | A USB data link is reported, and power alone is not. | `UsbDetectorTest`, `UsbDetectorInstrumentedTest` |
| DET-04 | Test | A SIM card that is present is reported. | `SimStateFilterTest`, `SystemSettingsDetectorTest` |
| DET-05 | Test | Developer options, USB debugging and a changed clock are reported. | `SystemSettingsDetectorTest`, `SystemSettingsPauseRearmTest`, `SystemSettingsPollInstrumentedTest` |
| DET-06 | Test | A clock that changed while the app was down is reported after the start, and small steps add up. | `ClockChangeWhileDownTest`, `ClockStepsAcrossRestartTest` |
| DET-07 | Test | After an update, a radio that was already on raises an alarm, and it alone does not start a wipe. | `UpdatedInstallRadioTest` |
| DET-08 | Review | Is every action that a detector listens for one that Android lets only the system send? One line for each action. | `detector/RadioStateDetector.kt`, `detector/UsbDetector.kt`, `detector/SystemSettingsDetector.kt`: the function `getIntentFilter` of each |
| DET-09 | Review | Does every violation type have a detector or an audit step that reports it? One `file:line` for each type. | `domain/model/Models.kt`, the enum `ViolationType`; `detector/`, `service/PostureAudit.kt`, `defense/SelfDefenseManager.kt` |
| DET-10 | Diff | Every change since `BASE` to a detector has a test for the breach it reports and for the quiet case. | `git diff "$BASE" "$COMMIT" -- app/src/main/java/com/airgate/detector` |

### 5.8 WIP: Decisions and Wipe

Each row looks in both directions: a wipe that must come, and a wipe that must not come.

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| WIP-01 | Test | A breach counts at most one point for each group in its window, and the limit starts the response that the owner chose. | `ThreatEngineTest`, `ThreatScoringStorageTest`, `Phase7And8IntegrationTest` |
| WIP-02 | Test | A real wipe stays real, and a simulated one never reaches the system call. | `WipeModeTest`, `DhizukuDestructiveOpsTest`, `DhizukuPlatformWipeApi34Test`, `DhizukuPlatformWipePre34Test`, `WipeInstrumentedTest` |
| WIP-03 | Test | A countdown ends on its deadline, also after a restart. Without the right to exact alarms the wipe comes at once, not late. | `ThreatEngineTest`, `GraceWipeSchedulerTest`, `GraceWipeTimingTest`, `GraceWipeReceiverTest`, `GraceWipeReceiverStorageTest`, `WipeDeadlineTest`, `GraceWipeSchedulerInstrumentedTest`, `GraceWipeExactAlarmInstrumentedTest` |
| WIP-04 | Test | A changed, deleted or older deadline does not stop or delay the wipe. | `WipeDeadlineTamperTest`, `LockedBootSyncTest` |
| WIP-05 | Test | A write that the phone refuses, or a read that fails, is not taken for an answer: no point is lost, no wipe starts or ends because of it. | `RefusedProtectedWritesTest`, `FailedProtectedReadsTest` |
| WIP-06 | Test | One Keystore error starts nothing. A failure at three checks in a row starts the tamper response. | `OutageCountPerCheckTest`, `KeystoreOutageIntegrityTest`, `StateIntegrityAuditTest`, `FalseTamperScenariosTest` |
| WIP-07 | Test | A lost key or PIN starts one response, not a second one for the same loss. | `ReplacedKeyResponseTest`, `LostPinDisarmTest`, `PinSetAgainAfterLossTest` |
| WIP-08 | Test | Each loss of the Device Owner raises an alarm, and a refused wipe is tried again. | `DeviceOwnerOutageAlarmTest`, `PostureAuditSelfDefenseTest`, `LockedBootTest` |
| WIP-09 | Test | The alarm reaches the screen or a notification. A breach or a countdown that comes during a disarm stays. | `AlarmNotifierTest`, `AlarmNotifierNotificationTest`, `AlarmActivityDisarmOrderTest`, `AlarmActivityPinDialogTest`, `PendingAlarmBannerFlowTest` |
| WIP-10 | Test | The wipe screen says whether the wipe is real or simulated. | `WipeGateFlowTest`, `WipeGateInstrumentedTest`, `StatusTextTruthTest` |
| WIP-11 | Review | Does every call of search `wipe` pass the dry-run decision before it reaches the system call? One `file:line` for each. | Search `wipe`; `policy/WipeController.kt`, `dhizuku/DhizukuDestructiveOps.kt` |
| WIP-12 | Review | Can a simulated breach of search `simulate` start only from the settings screen while dry-run is on? | Search `simulate`; `ui/components/DeveloperTestingCard.kt` |
| WIP-13 | Review | Does every line of search `swallow` in `engine/`, `receiver/` and `service/` keep the alarm and the countdown when the call fails? | Search `swallow` |
| WIP-14 | Diff | Every change since `BASE` to the decision, the countdown or the wipe has a test in both directions. | `git diff "$BASE" "$COMMIT" -- app/src/main/java/com/airgate/engine app/src/main/java/com/airgate/policy app/src/main/java/com/airgate/receiver app/src/main/java/com/airgate/dhizuku/DhizukuDestructiveOps.kt` |

### 5.9 CLK: Time Sources

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| CLK-01 | Test | Deadlines, lockouts and windows run on a clock that nobody can set, and it never goes back. | `MonotonicClockTest`, `MonotonicClockStorageTest`, `TimeSourceRegressionTest` |
| CLK-02 | Test | That clock goes on after a restart, and a restart is told apart from a changed value. | `MonotonicRebootTest`, `BootCountWriteTest`, `WindowsAcrossRestartsTest`, `BootIdInstrumentedTest` |
| CLK-03 | Test | A moved, damaged or older clock record starts the tamper response. | `ClockAnchorTamperTest`, `StateRollbackAndDeletionTest` |
| CLK-04 | Review | Does every line of search `wall` only stamp a record for the screen or find a changed clock, and never decide a deadline, a lockout or a window? | Search `wall` |

### 5.10 STO: Stored State

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| STO-01 | Test | A protected value is encrypted and bound to its name. A changed, moved, deleted or older one is found. | `ProtectedPrefsStoreTest`, `ProtectedPrefsStoreStorageTest`, `StoredStateIntegrityTest`, `StateRollbackAndDeletionTest`, `KeystoreStateGenerationTest`, `KeystoreStateGenerationInstrumentedTest` |
| STO-02 | Test | Deleted settings are read as the strict ones: an armed watchdog stays armed, and a real mode stays real. | `DeletedConfigKeyFallbackTest`, `AppConfigStoreTest` |
| STO-03 | Test | Scores, windows and violation records are protected like the settings. | `ProtectedViolationRecordsTest`, `SecurityStateRepositoryTest` |
| STO-04 | Test | Reads and writes that run together lose nothing and do not look like tampering. | `CounterConcurrencyTest`, `CounterConcurrencyStorageTest`, `ReadDuringWriteTest`, `ProtectedPrefsStoreManifestCacheTest`, `AppConfigStoreCacheTest`, `EnforcementStateStoreCacheTest`, `PrivateRepositoryKeystoreInstrumentedTest` |
| STO-05 | Test | A key is created again only when it is really lost and the Keystore works. | `KeystoreKeyRecoveryTest`, `KeystoreFailedLookupTest`, `KeystoreKeyReplacementTest`, `KeystoreKeyReplacementInstrumentedTest` |
| STO-06 | Test | A save is whole or refused, and the app does not go on with a setting that it could not store. | `AppConfigStoreStorageTest`, `AppConfigStoreInstrumentedTest`, `SecurityStateFlowTest`, `SecurityStateFlowInstrumentedTest`, `ReviewFollowUpStoreTest`, `UnreadableSettingsUiTest` |
| STO-07 | Review | Does every line of search `crypto` use a library call with AES-GCM, HMAC-SHA-256, SHA-256 or PBKDF2, with keys that stay in the Android Keystore, and does every salt of search `random` come from `SecureRandom`? | Search `crypto`; search `random`; `data/crypto/KeystoreManager.kt`, `data/crypto/PinManager.kt` |
| STO-08 | Review | Does every line of search `files` outside `data/repository/ProtectedPrefsStore.kt` hold only the theme, the record for a locked phone, a clock record with its own check value, or the removal of an old plain value? | Search `files` |
| STO-09 | Diff | Every stored value added since `BASE` is protected and has a test for a change, a deletion and an older copy. | `git diff "$BASE" "$COMMIT" -- app/src/main/java/com/airgate/data` |

### 5.11 PIN: Armed PIN and Weakening Changes

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| PIN-01 | Test | The PIN is kept only as a hash with a random salt, keyed by a key of the Android Keystore. | `PinManagerTest`, `PinKeyedHashTest`, `PinStoreTest`, `PinManagerInstrumentedTest`, `PinStoreInstrumentedTest` |
| PIN-02 | Test | A try is counted before it is checked, and no PIN is checked while the count cannot be saved. | `PinTryTest`, `CounterConcurrencyTest`, `RefusedProtectedWritesTest` |
| PIN-03 | Test | The lockout grows, survives a restart, cannot overflow, and a changed file does not shorten it. | `PinLockoutPolicyTest`, `PinLockoutDeadlineTest`, `PinLockoutIntegrityTest`, `PinLockoutStorageTest`, `PinLockoutOverflowInstrumentedTest` |
| PIN-04 | Test | A PIN that could not be checked is neither right nor wrong. | `PinCheckOnKeystoreErrorTest`, `AuthPinSubmitDecisionTest`, `PinGateTest`, `PinVerifyDialogTest` |
| PIN-05 | Test | A lost or damaged PIN opens nothing. The loss starts the tamper response, and a new PIN does not hide it. | `PinKeyLossTest`, `PinStatesTest`, `PinKeyBackTest`, `AuthPinRecoveryRepositoryTest`, `LostPinDisarmTest` |
| PIN-06 | Test | The first-PIN screen comes only on a new install, and a change of the PIN asks for the old one. | `AuthPinScreenTest`, `PinManagementScreenTest`, `StoredStateIntegrityTest` |
| PIN-07 | Test | A record of an older version still opens, and the next right entry upgrades it. | `PinRecordUpgradeTest`, `PinKeyedHashTest` |
| PIN-08 | Test | While armed, every change that weakens the watchdog asks for the PIN, in the screens and in the store. | `ArmedWeakeningTest`, `ArmedWeakeningSaveConfigTest`, `ArmedWeakeningSettingsUiTest`, `DebugBlockToggleTest`, `ReviewFollowUpUiTest` |
| PIN-09 | Review | Does `isWeakenedBy` look at every field of `AppConfig` that can lower the protection? One line for each field. | `domain/model/Models.kt` |
| PIN-10 | Review | Does every screen of search `pin` check the PIN inside `tryPin`, so that no screen goes around the count? | Search `pin` |
| PIN-11 | Review | Does every comparison of search `compare` that decides about a PIN or a check value run in constant time? | Search `compare` |
| PIN-12 | Review | Is every PIN field masked, with a keyboard type for passwords, and is no typed PIN kept in saved state? | `ui/components/PinField.kt`; `git grep -n rememberSaveable "$COMMIT" -- app/src/main` prints nothing |

### 5.12 DPC: Device Owner Bridge and Self-Defense

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| DPC-01 | Test | Airgate uses Dhizuku only when its package, its admin component and its signing certificate are the expected ones. | `DhizukuServerIdentityTest`, `DhizukuFirstCallTest`, `DhizukuExecutorInstrumentedTest` |
| DPC-02 | Test | A Device Owner call runs on its own thread with a time limit. A late or closed call counts as refused, and a queued wipe does not run later. | `DhizukuManagerThreadingTest`, `DhizukuManagerTransactionEpochTest`, `DhizukuManagerTransactionEpochInstrumentedTest` |
| DPC-03 | Test | The armed watchdog sets its restrictions and blocks its own force stop and removal. | `DhizukuAndPolicyTest`, `DevicePolicyEnforcerInstrumentedTest` |
| DPC-04 | Test | The shield status shows a protection as active only when it was read back. An unreadable one is unknown. | `ShieldStatusCheckerTest`, `ShieldStatusCheckerInstrumentedTest`, `ProtectionVectorsContentTest` |
| DPC-05 | Test | Airgate compares its own signer with the pin of the build. A missing pin or an unreadable signer is a fail. | `SelfDefenseSignatureVerificationTest`, `SelfDefenseSignatureInstrumentedTest`, `PostureAuditSelfDefenseTest`, `Phase6DefenseTest` |
| DPC-06 | Review | Does every call to the Device Owner go through `dhizuku/DhizukuManager.kt`, after the identity check? One `file:line` for each. | Search `owner` |
| DPC-07 | Review | Does every line of search `reflect` name a fixed class and member, and count as refused or unknown when Android does not have it? | Search `reflect` |
| DPC-08 | Diff | Every change since `BASE` to the expected Dhizuku package, component or certificate was meant. | `git diff "$BASE" "$COMMIT" -- app/src/main/java/com/airgate/dhizuku/DhizukuServerIdentity.kt` |

### 5.13 AND: Android Platform

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| AND-01 | Test | No stored value goes into a backup or to a new phone, the inner parts are not exported, and the windows cannot be recorded. | `ManifestProtectionTest`, `ManifestBluetoothPermissionsTest` |
| AND-02 | Guard | The app has no code and no permission for a connection. | Search `network` prints nothing; REL-04 passes |
| AND-03 | Review | Are `MainActivity` and `BootReceiver` the only exported parts, and does neither act on data that another app sends with the start? | `app/src/main/AndroidManifest.xml`; `MainActivity.kt`, `receiver/BootReceiver.kt` |
| AND-04 | Review | Does every activity of search `windows` set `FLAG_SECURE` before it shows anything? | Search `windows` |
| AND-05 | Review | Is every `PendingIntent` of search `pending` immutable, for a named part of this app? | Search `pending` |
| AND-06 | Review | Does every permission in the manifest have a use in the code? One `file:line` for each. | `app/src/main/AndroidManifest.xml` |
| AND-07 | Review | Does no line of search `log` print a PIN, a hash, a key or a stored value? | Search `log` |
| AND-08 | Test | The alarm over the lock screen ends only after a disarm that is stored. Opened again, it still shows the countdown or the alarm that waits. | `AlarmActivityPinDialogTest`, `AlarmActivityDisarmOrderTest` |
| AND-09 | Diff | Every change since `BASE` to the manifest or the backup rules was meant. | `git diff "$BASE" "$COMMIT" -- app/src/main/AndroidManifest.xml app/src/main/res/xml` |

### 5.14 TST: Health of the Evidence

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| TST-01 | Guard | The unit tests ran for `COMMIT` and passed. | R1 step `Unit tests` succeeded; `grep -oE '> Task :(app:testDebugUnitTest\|buildSrc:test)( .*)?$' "$REPORT_DIR/R1.log"` prints two lines that end in the task name or in `FROM-CACHE` |
| TST-02 | Guard | No test is switched off or left out. | Search `skip` prints only lines that leave out `ScreenshotCaptureTest`, which takes pictures and checks nothing |
| TST-03 | Guard | Every emulator test ran and passed. | R1 step `Instrumented tests` succeeded; in its log the number in `Starting <n> tests` is one less than `git grep -hE '^ *@Test' "$COMMIT" -- 'app/src/androidTest/*.kt' \| wc -l`, and the last count says `(0 skipped) (0 failed)` |
| TST-04 | Guard | The tests run the code that ships: no build type has code or a switch of its own. | Search `debug-only` prints nothing; `git ls-files app/src/debug app/src/release` prints nothing; `isMinifyEnabled` is `false` in `app/build.gradle.kts` |
| TST-05 | Diff | Every test class deleted since `BASE` was replaced, or its subject is gone. | `git diff --diff-filter=D --name-only "$BASE" "$COMMIT" -- 'app/src/test/*' 'app/src/androidTest/*' 'buildSrc/src/test/*'` |
| TST-06 | Review | Does every entry under a `Security` heading of the changelog have a test at `COMMIT`? One class for each entry since `BASE`. | `CHANGELOG.md` |

### 5.15 DOC: Claims

| ID | Kind | What must hold | Answer from |
|---|---|---|---|
| DOC-01 | Review | Does every security claim in the public documents have a passing check here? One row for each claim. A claim with no check is a fail. | `README.md`, `SECURITY.md`, `user-guide.md` |
| DOC-02 | Test | The documented limits, defaults, violations and PIN questions are those of the code. | `PlatformLimitsDocTest`, `SignaturePinLimitDocTest`, `DocumentedDefaultsTest`, `ViolationGuideCoverageTest`, `ArmedWeakeningTest` |
| DOC-03 | Test | The words on the screens say what the app does in that moment. | `StatusTextTruthTest`, `WatchdogServiceEnforcementTest` |
| DOC-04 | Review | Do the release steps in `CONTRIBUTING.md` match the workflow? | `CONTRIBUTING.md`, `.github/workflows/release.yml` |

## 6. Coverage

### 6.1 Areas

In each area the checks look at four things. `not checked` stands where no check exists, with the reason.

| Area | Authorization | Input validation | Dependencies and configuration | Scanner and policy results |
|---|---|---|---|---|
| Life cycle (LIF) | LIF-05, LIF-07, LIF-09 | LIF-01, LIF-08 | LIF-02, LIF-03, LIF-04, LIF-06 | SCN-02, SCN-04 |
| Detection (DET) | DET-08 | DET-01, DET-02, DET-03, DET-04, DET-05, DET-06 | DET-07, DET-09, DET-10 | SCN-02, SCN-04 |
| Decisions and wipe (WIP) | WIP-09, WIP-11, WIP-12 | WIP-01, WIP-04, WIP-05 | WIP-02, WIP-03, WIP-06, WIP-07, WIP-08, WIP-10, WIP-13, WIP-14 | SCN-02, SCN-04 |
| Time sources (CLK) | `not checked`: every part of the app may read the clock, so there is nothing to authorize | CLK-03, CLK-04 | CLK-01, CLK-02 | SCN-04 |
| Stored state (STO) | STO-02, STO-08 | STO-01, STO-03, STO-04 | STO-05, STO-06, STO-07, STO-09 | SCN-02, SCN-04 |
| PIN and weakening changes (PIN) | PIN-02, PIN-05, PIN-06, PIN-08, PIN-09, PIN-10 | PIN-04, PIN-12 | PIN-01, PIN-03, PIN-07 | PIN-11, SCN-04 |
| Device Owner bridge and self-defense (DPC) | DPC-01, DPC-03, DPC-06 | DPC-02, DPC-05, DPC-07 | DPC-04, DPC-08 | SCN-03, SCN-04 |
| Android platform (AND) | AND-03, AND-05, AND-08 | AND-03 | AND-01, AND-02, AND-04, AND-06, AND-09 | AND-07, SCN-02, SCN-04 |
| Side channels | PIN-02, PIN-03 | `not checked`: the length of an input is no secret here | PIN-01, PIN-11 | `not checked`: no tool here measures time (LIM-03) |
| Supply chain and release (GOV, SCN, SUP, REL) | GOV-01, GOV-02, GOV-03, GOV-04, GOV-05, GOV-06, GOV-11, SUP-08, REL-01, REL-02 | SUP-07, REL-04, REL-05 | SUP-01, SUP-02, SUP-03, SUP-04, SUP-05, SUP-06, SUP-09, SUP-10, REL-03, REL-08, GOV-07 | SCN-01, SCN-02, SCN-03, SCN-04, SCN-05, SCN-06, GOV-08, GOV-09, GOV-10, REL-06, REL-07 |

The rows INV-01, INV-02, INV-03, INV-04, INV-05, INV-06, INV-07, TST-01, TST-02, TST-03, TST-04, TST-05, TST-06, DOC-01, DOC-02, DOC-03 and DOC-04 serve every area: they show that the evidence is for this commit, that it is whole, and that the documents say what the checks show.

### 6.2 Critical Paths

A path passes only when every check in its row passes. One failed check fails the path.

| Critical path | Files | Checks | Of these, a test or a CI job |
|---|---|---|---|
| Decision, countdown and wipe | `engine/`, `policy/WipeController.kt`, `receiver/GraceWipeReceiver.kt` | WIP-01, WIP-02, WIP-03, WIP-04, WIP-05, WIP-06, WIP-07, WIP-08, WIP-09, WIP-10, WIP-11, WIP-12, WIP-13, WIP-14, LIF-02 | WIP-01, WIP-02, WIP-03, WIP-04, WIP-05, WIP-06, WIP-07, WIP-08, WIP-09, WIP-10, LIF-02 (R1) |
| Service, receivers and detectors | `service/`, `receiver/`, `detector/` | LIF-01, LIF-02, LIF-03, LIF-04, LIF-05, LIF-06, LIF-07, LIF-08, LIF-09, DET-01, DET-02, DET-03, DET-04, DET-05, DET-06, DET-07, DET-08, DET-09, DET-10 | LIF-01, LIF-02, LIF-03, LIF-04, LIF-05, LIF-06, LIF-07, DET-01, DET-02, DET-03, DET-04, DET-05, DET-06, DET-07 (R1) |
| Stored state, clock and PIN | `data/repository/`, `data/crypto/` | STO-01, STO-02, STO-03, STO-04, STO-05, STO-06, STO-07, STO-08, STO-09, CLK-01, CLK-02, CLK-03, CLK-04, PIN-01, PIN-02, PIN-03, PIN-04, PIN-05, PIN-06, PIN-07, PIN-08, PIN-09, PIN-10, PIN-11, PIN-12 | STO-01, STO-02, STO-03, STO-04, STO-05, STO-06, CLK-01, CLK-02, CLK-03, PIN-01, PIN-02, PIN-03, PIN-04, PIN-05, PIN-06, PIN-07, PIN-08 (R1) |
| Device Owner bridge and self-defense | `dhizuku/`, `defense/`, `policy/DevicePolicyEnforcer.kt` | DPC-01, DPC-02, DPC-03, DPC-04, DPC-05, DPC-06, DPC-07, DPC-08, WIP-02, WIP-08 | DPC-01, DPC-02, DPC-03, DPC-04, DPC-05, WIP-02, WIP-08 (R1) |
| Signed release | `.github/workflows/release.yml`, `tools/verify-release.sh`, `buildSrc/src/main/kotlin/com/airgate/signing/` | REL-01, REL-02, REL-03, REL-04, REL-05, REL-06, REL-07, REL-08, SUP-01, SUP-05, SUP-08, GOV-04, GOV-05, GOV-06, GOV-07 | REL-04, REL-05, REL-08, SUP-01 (R1), REL-07 (R3) |

### 6.3 Checks That Are Easy to Leave Out

An audit that asks only how the watchdog could be silenced, or how a wrong wipe could be forced, misses these rows. The table says what each group adds.

| Checks | What they add |
|---|---|
| INV-01, INV-02, INV-03, INV-04, INV-05, INV-06, INV-07 | The commit itself: every change came through a green pull request, and no guard was loosened on the way |
| GOV-01, GOV-02, GOV-03, GOV-04, GOV-05, GOV-06, GOV-07, GOV-08, GOV-09, GOV-11 | Branch and tag rules, the release environment, where the signing key is kept, secret scanning, private reports, code owners |
| SCN-01, SCN-02, SCN-03, SCN-05, SCN-06 | The self-test of the supply-chain guard, lint, the reason for every suppression and dismissed alert, known vulnerabilities of the libraries |
| SUP-02, SUP-03, SUP-06, SUP-07, SUP-08, SUP-09, SUP-10 | Library sources and changes, SDK packages, event text in scripts, jobs with a write token, the test jars, programs that the build starts |
| REL-01, REL-02, REL-03, REL-05, REL-06, REL-07, REL-08 | The order of the release steps, no shared cache, the self-test of the release checks, what was published and by which signer |
| LIF-02, LIF-04, LIF-05, LIF-06, LIF-08, LIF-09 | The time before the first unlock, the right to exact alarms, the arming gates, threads, every receiver and every line that stops something |
| DET-07, DET-08, DET-10 | Updates with a radio on, who may send each broadcast, new detectors |
| WIP-05, WIP-06, WIP-07, WIP-10, WIP-12, WIP-13, WIP-14 | Refused writes, Keystore errors, one response for one loss, honest wipe screens, simulated breaches, swallowed errors |
| CLK-04 | Every use of the wall clock, line by line |
| STO-02, STO-03, STO-04, STO-06, STO-07, STO-08, STO-09 | Strict defaults, violation records, parallel reads and writes, whole saves, library ciphers, every plain write |
| PIN-02, PIN-04, PIN-06, PIN-07, PIN-10, PIN-12 | The count before the check, a PIN that could not be checked, the first-PIN screen, old records, every screen that asks, the input field |
| DPC-02, DPC-03, DPC-04, DPC-07, DPC-08 | Late calls, the restrictions of the armed watchdog, an honest shield status, reflection, changes to the expected Dhizuku |
| AND-04, AND-05, AND-06, AND-07, AND-09 | Windows, pending intents, the use of each permission, logs, manifest changes |
| TST-01, TST-02, TST-03, TST-04, TST-05, TST-06 | The evidence itself: tests that ran, none switched off, the same code in the tests and in the release |
| DOC-01, DOC-02, DOC-03, DOC-04 | Each claim of the documents has a check, or fails |

## 7. What These Checks Cannot Prove

A pass shows that a named protection was in place at `COMMIT` and gave the stated result. It does not show that nobody can get past it: this audit attacks nothing. A report with only passes does not mean that Airgate is secure, and the report says so in its first lines. Each question below stays `not checked` in every report. The section "Design limits" of `SECURITY.md` lists what Airgate does not claim to prevent.

| ID | What stays open | Why |
|---|---|---|
| LIM-01 | That no defect exists, and that no protection can be passed. | A test covers the cases someone wrote. Only an attack could show more |
| LIM-02 | That a guard or a named search sees every form of a pattern. | Both match text. A renamed helper or generated code can pass |
| LIM-03 | That the time of a PIN check reveals nothing. | PIN-11 shows a constant-time comparison. Nobody measures a phone |
| LIM-04 | How real radios, a real SIM card, a USB device or a real NFC reader behave. | The JVM tests use stand-ins, and the emulator has only some of these parts |
| LIM-05 | That a real Device Owner accepts the restrictions and carries out the wipe. | No test phone has Dhizuku as Device Owner. A test wipe ends at a stand-in or in a refusal |
| LIM-06 | The behaviour on Android versions and phones other than the emulator with Android 15. | The JVM tests imitate some other versions. Phone makers change alarms, battery rules and boot order |
| LIM-07 | How strong the Keystore of a phone is, and that nobody can put back an older one. | The emulator keeps its keys in software |
| LIM-08 | What Factory Reset Protection does after a wipe. | It needs a real phone with an account |
| LIM-09 | That Dhizuku, the libraries, the actions and the build tools are honest and free of defects. | A certificate or a checksum shows the origin of a file, not its quality |
| LIM-10 | That no library has a vulnerability. | A scanner knows only published ones, and only for the libraries it is told about (SCN-06) |
| LIM-11 | Any setting before or after the moment it was read. | An administrator can change it at any time |
| LIM-12 | That a reader saw everything. | A Review check depends on who reads. The second reader makes a mistake less likely, not impossible |

## 8. Report

The report stays in `REPORT_DIR`, outside the repository.

```text
# Airgate Defensive Audit Report

Commit: <COMMIT>          Base: <BASE>          Date: <RUN_DATE>
Playbook revision: <n>    Areas: <AREAS>
Reader: <person, or agent and model>    Second reader: <person, or agent and model>

## Result
Pass <n>, fail <n>, not checked <n>, total <rows of section 5 in AREAS>.
This audit attacked nothing. A pass does not show that a protection cannot be broken.

| Area | Pass | Fail | Not checked | Area passes |
| Critical path | Failed checks | Checks not checked | Path passes |

## Failed Checks
| ID | What was found | Evidence | What it puts at risk | Where else (search and result) | Reported as |

## Not Checked
| ID | Reason | What would answer it |

## Changes Since BASE
One line for each changed allow-list, guard, suppression, dependency and setting.

## Passed Checks
| ID | Evidence |

## Limits
Each limit of section 7 that applies, with the passed checks it applies to.

## Proposed Checks
| Question | Kind | Evidence that would answer it | Why no existing row covers it |
```

- The three counts add up to the number of rows. A missing row is `not checked`, never left out.
- A failed check that could help an attacker goes only to the private report form. Any other failed check becomes an issue.
- The report does not use the words secure, safe or proven for Airgate. It names the check and its result.
- A fix ships with a test that fails without it. The next audit runs the failed check again at the new commit.

## 9. Self-Check

Run this at the start of each audit (INV-02) and in every pull request that changes this file. It needs the functions of section 4 and `COMMIT`. Every line it prints is a mistake in this file.

```bash
P=docs/auditing-airgate-defensive.md
ids() { grep -owE '[A-Z]{3}-[0-9]{2}' | sort -u; }
checks() { sed -n '/^## 5\./,/^## 6\./p' "$P"; }

# Every path exists, from the root or from the package folder of the app.
grep -oE '(^|[ `"])(\.github|app|buildSrc|docs|gradle|tools|data|defense|detector|dhizuku|domain|engine|policy|receiver|service|ui)/[A-Za-z0-9_.*/-]*' "$P" | sed -E 's/^[ `"]//; s/[.]$//' | sort -u | grep -vE '^app/src/(debug|release)$' |
  while IFS= read -r p; do [ -n "$(git ls-files -- "$p" "app/src/main/java/com/airgate/$p" | head -1)" ] || echo "no such path: $p"; done

# Every test class of a Test row exists and has a test.
checks | grep -E '^\| [A-Z]{3}-[0-9]{2} \| Test ' | awk -F' [|] ' '{ print $4 }' | grep -oE '`[A-Za-z0-9]+`' | tr -d '`' | sort -u |
  while IFS= read -r n; do tests_in "$n" | grep -qE ' [1-9][0-9]* (JVM|emulator)$' || echo "no such test class: $n"; done

# Every workflow, job and step that this file names exists.
grep -oE '`[a-z]+\.yml`' "$P" | tr -d '`' | sort -u | while IFS= read -r w; do [ -e ".github/workflows/$w" ] || echo "no such workflow: $w"; done
grep -oE '([Jj]ob|step) `[^`]+`' "$P" | sed 's/^[A-Za-z]* //' | tr -d '`' | sort -u | while IFS= read -r n; do
  re="$(printf %s "$n" | sed 's/[^A-Za-z0-9 ]/./g')"
  grep -qE "^ +(- )?name: \"?$re|^  $re:\$" .github/workflows/*.yml || echo "no such job or step: $n"
done

# Every used ID is defined once, and every check appears in section 6.
rows() { sed '/^## 6\./,/^## 7\./d' "$P" | grep -oE '^\| [A-Z]{3}-[0-9]{2} \|'; }
rows | sort | uniq -d | sed 's/^/defined twice: /'
comm -23 <(ids < "$P") <(rows | ids) | sed 's/^/not defined: /'
comm -13 <(sed -n '/^### 6\.1/,/^### 6\.2/p' "$P" | ids) <(rows | ids) | grep -v '^LIM' | sed 's/^/not in section 6.1: /'

# Every named search exists and runs.
checks | grep -oE '[Ss]earch `[a-z-]+`' | grep -oE '`[a-z-]+`' | tr -d '`' | sort -u |
  while IFS= read -r n; do find_at "${COMMIT:-HEAD}" "$n" > /dev/null || echo "no such search: $n"; done
```

## 10. Maintenance

- A pull request that renames or removes a test, script, workflow job or setting named here updates the row in the same pull request.
- A new detector, receiver, permission, exported component, stored value, path to a wipe, setting that can weaken the watchdog, Device Owner call or workflow trigger needs a row, or a named search that finds it.
- A fixed finding gets its regression test first. It gets a row here only when no row covers its class. The row names the test and describes no attack.
- An ID is never given to another check. A removed check stays in the revision history with its reason.
- This file is public. It holds no audit result, no unfixed finding, no advisory text and no input that breaks something.

### Revision History

| Revision | Date | Change |
|---|---|---|
| 1 | 2026-12-27 | First version |
