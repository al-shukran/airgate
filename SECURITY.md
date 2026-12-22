# Security Policy

Airgate is an offline watchdog for air-gapped Android devices. Report vulnerabilities privately — never in a public issue.

## Reporting a vulnerability

Do **not** open a public issue for a security problem, and never include real PINs, keystore material, signing keys, or any secret material anywhere public. Report privately via the repository's **Security tab → "Report a vulnerability"** button (GitHub's private vulnerability reporting) and include:

- Affected component (`app/`, the Dhizuku/Device Owner interop, or the wipe/hardening paths) and version.
- Android version and device model.
- A minimal reproduction, with any test data clearly marked as synthetic.
- Impact, and a suggested fix if you have one.

This is a personal, single-maintainer project: expect an acknowledgment within 5 working days, and a fix plus advisory for confirmed issues.

## Scope

- `app/` — the Android app (Kotlin/Compose): detectors, threat engine, PIN manager, and self-defense.
- `app/src/main/java/.../dhizuku/` — the Dhizuku Device Owner interop and privileged policy enforcement.
- `tools/` — the mockup/screenshot and emulator harness.

Out of scope are third-party dependencies and the operating system; report those to their owners.

## Design limits

These limits are known and documented; reports that only restate them are out of scope.

- **The signature pin lives inside the APK.** The self-defense audit compares the app's signing certificate with `BuildConfig.EXPECTED_SIGNATURE_HASH` (`app/build.gradle.kts`), and `SelfDefenseManager.verifyAppSignature` reads that constant from the running APK. Someone who rewrites the APK can change the constant to match a new signing key, so the check cannot detect a modified, re-signed build. It does detect an APK re-signed without patching the constant. Android itself refuses to install a differently signed APK as an update over the installed app, so a re-signed build needs Airgate removed first. Once the watchdog has enforced its policies (on its first audit after arming), the Device Owner blocks uninstalling Airgate; before that first audit, and while paused, uninstalling stays possible. Install Airgate only from the published release and compare the APK's SHA-256 with the published value.
- **Stopping Airgate is blocked only through the Device Owner, and only on Android 11 or later.** While the watchdog is armed, the Device Owner (Dhizuku) blocks uninstalling Airgate and, on Android 11 or later, force stopping it and clearing its storage. These blocks are not in place before the first audit after arming, while paused, while Dhizuku is unavailable, or on Android 8 to 10 for force stop and clear storage. A stopped app runs no code, so it can raise no alarm and start no wipe, and Android does not start a force-stopped app at boot: monitoring resumes only when Airgate is opened again. Airgate keeps no heartbeat, so a gap in monitoring is not reported afterwards: on Android 8 to 10 nothing tells a force stop apart from a crash or a low-memory kill, and a tamper response raised in error wipes the phone. Android deletes Airgate's Keystore entries together with its storage, so after Clear storage, where it is not blocked, Airgate starts as a fresh install and cannot tell.
- **Before the first unlock after a restart, only a running countdown runs.** Until the phone is unlocked once after a restart, Android keeps Airgate's credential-encrypted storage (settings, Armed PIN, threat score and enforcement state) locked, so the detectors, the periodic audit and the alarm screens start only at the first unlock: a radio or USB change made before it is not detected or recorded. A wipe countdown that was running keeps running. Its deadline, whether it is real or simulated, and whether the wipe includes the reset protection data are kept in device-protected storage, which the system can read from boot without the lock-screen credential: someone able to read Airgate's device-protected files on a locked phone learns whether a countdown runs, its mode and when it ends. Nothing else is stored there. A real countdown whose deadline passes before the first unlock runs the wipe then if the Device Owner (Dhizuku) answers before the first unlock, and otherwise at the first unlock. A countdown can be cancelled only after unlocking, with the Armed PIN, before its deadline. The time the phone is on counts toward the deadline, locked or unlocked, however often it restarts. While a countdown runs, its clock is saved every 10 seconds and the CPU is kept awake for that, so each restart delays the wipe by about 10 seconds at most. Before the first unlock a second foreground service (`LockedCountdownService`) does this, from the moment Android starts apps after a restart: a start-up interrupted before that point is not counted. Time while the phone is powered off is not counted either.
- **Stored state relies on the Android Keystore.** Settings, the Armed PIN and the enforcement state are encrypted and authenticated with keys held in the Android Keystore, and Keystore markers reveal a deleted value, a deleted file or an older copy put back. Such a change starts the tamper response: it is detected, not prevented. The tamper response also runs while the watchdog is paused, as a real wipe when Dry-Run is off. A failing Keystore operation (an error from the Keystore itself, not from the stored data) is not taken for such a change: it starts the tamper response only when it fails on three audit checks in a row (about 30 seconds), and until then a value it cannot read is treated as unreadable, as below. The clock that times countdowns and lockouts keeps a floor in the Keystore; an older clock record put back is detected only when it is older than one step of that floor (15 minutes, or 1 minute once a deadline is set). A deleted or unreadable threat score reads as the highest Threat Limit. A deleted or unreadable Armed value reads as armed. Whether the last saved settings were live (Armed with Dry-Run off) is known only from a Keystore marker; when that marker cannot be read or written, an unreadable Armed or Dry-Run value reads as Dry-Run on, so the tamper response is simulated. Without a working Keystore no protected value can be stored or read. The Keystore shares the trust of the phone itself: on a rooted phone, or one running a modified system, these checks are not a guarantee.
- **The clock tells reboots apart by the kernel's boot id.** Where Android does not let the app read it, a reboot is seen only when the uptime is lower than at the last clock checkpoint. A reboot after which Airgate first runs later than that misses up to the uptime of the earlier boot, so a countdown or lockout ends later by that much, never earlier.

## Reporting a non-security bug

Use the issue templates in `.github/ISSUE_TEMPLATE/`, and keep in mind the app's ground rules from `CONTRIBUTING.md`: no real secret material, no network, no persistence.
