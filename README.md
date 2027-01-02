<img src="art/readme/banner.png" alt="Airgate banner: offline watchdog for a cold-storage phone" width="100%">

# Airgate

**Airgate** is an offline, Device-Owner-assisted watchdog designed for dedicated crypto cold-storage Android devices.

<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="art/readme/1-armed-dark.png"><img src="art/readme/1-armed-light.png" width="260" alt="Step 1, armed: Airgate dashboard with protection active and a threat score of 0 of 3 points, in dry-run mode"></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="art/readme/2-breach-dark.png"><img src="art/readme/2-breach-light.png" width="260" alt="Step 2, breach: full-screen alarm reading Wipe Imminent, with a Disarm and Cancel Wipe button that needs the PIN"></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="art/readme/3-wipe-dark.png"><img src="art/readme/3-wipe-light.png" width="260" alt="Step 3, wipe: Simulated Wipe screen after the countdown; dry-run mode, no data is destroyed"></picture>
</p>

## Features

### Monitoring

- **16 violation signals** across three scoring groups — Wireless, USB, and System Tamper — each with its own trigger, response tier, and alarm/point behavior (see the [violation matrix](#violation-matrix) below).
- **Always-on watchdog** — a foreground service (`WatchdogService`) drives four detectors (network, radio state, USB, system settings). Most events are caught instantly by system broadcasts (airplane-mode flips, USB attach, time/SIM changes); the rest are audited by a 10-second background poll, which also reads the live Bluetooth, Wi-Fi hotspot, NFC and airplane-mode state so a radio that was already on (or airplane mode already off) when monitoring started is still detected. A network or USB data session that comes up while the watchdog is paused is reported once it is armed again, and a clock change made while the app was not running is reported when it runs again. The network detector's connectivity listener self-heals: if it cannot register, the audit tick retries with backoff and raises a `MONITOR_REGISTRATION_FAILED` violation instead of failing silently.
- **Survives process death** — a 15-minute AlarmManager safety-net re-runs the full posture audit even if the service is killed.

### Threat scoring & response

- **Weighted tiered accounting** — each scoring group can claim at most one threat point per 24-hour window, so a single flapping radio cannot farm points. The persistent threat streak is measured against a configurable wipe threshold (default **3**).
- **Four response tiers** — `LOG_ONLY` (audit), `ALARM` (harden + full-screen alarm), `ALARM_STREAK` (harden + point + alarm), and `INSTANT_WIPE` (bypass the streak and wipe at once, or after the grace countdown when a grace window is set). A tampered app signature routes through the `INSTANT_WIPE` tier by default; lost Device Owner authority raises an `ALARM` and never wipes.
- **Grace countdown** — an optional grace window delays the wipe behind a countdown screen instead of wiping instantly. The countdown deadline runs on a reboot-surviving monotonic clock, so changing the system clock cannot stretch or skip it, and it is armed as an exact alarm: if the "Alarms & reminders" access needed to fire that alarm is ever unavailable, the app fails closed to an immediate wipe rather than presenting a deadline it cannot guarantee, recording the escalation distinctly in the audit alarm ("WIPE EXECUTED / FAILED — EXACT ALARM LOST"). The direct-boot-aware watchdog service starts at boot and a countdown running at a restart keeps running before the phone is unlocked again: its deadline and mode are kept in device-protected storage, its alarm is set again for the time left, its progress is saved every 10 seconds so another restart delays it by about 10 seconds at most, and a real countdown whose deadline passes while the phone is still locked runs the wipe then, or at the first unlock when the Device Owner does not answer before it. The detectors and the audit start only at the first unlock after a restart (see "Design limits" in `SECURITY.md`).
- **Wipe scope** — the wipe is a full factory reset, optionally including FRP (Factory Reset Protection) data. The platform's wipe APIs are fire-and-forget, so the engine tracks the honest result — `ACCEPTED` (the system took over the erase), `SIMULATED` (dry-run), or `REJECTED` — and a refused wipe returns to the alarm state and raises a "WIPE FAILED" alarm instead of silently claiming success.
- **Dry-Run mode (default ON)** — every destructive action is simulated until you deliberately go live, and turning it off requires a confirmation dialog that spells out the consequence.

### Reactive & self-defense

- **Reactive hardening** — on breach, the engine re-asserts airplane mode and re-locks the Device Owner restrictions.
- **Self-defense audit** — periodically verifies the expected Dhizuku Device Owner package, admin component, and signing certificate before using or reporting the delegated authority, while pinning the app's own signature (hash baked into the build from the signing certificate) to detect compromise.
- **Block Debugging Features** — a single toggle governs ADB / developer-options enforcement; **USB data transfer** (MTP/PTP/ADB/accessory/MIDI/tethering/ethernet) is *always* enforced regardless of that toggle.

### App experience

- **Armed PIN lock** — keyed by a key held in the Android Keystore, then PBKDF2-HMAC-SHA256 with 600,000 rounds and a random salt, 5-attempt lockout with exponential backoff; the same PIN guards alarm disarm, streak clearing, and settings. PIN material and settings are encrypted at rest in the Android Keystore, and lockout runs on a monotonic clock — a manual clock change cannot bypass it.
- **Arming gate** — the watchdog can only be switched on while the Armed PIN is configured and readable, the app can post notifications, Bluetooth state can be read (BLUETOOTH_CONNECT), and exact-alarm access ("Alarms & reminders") is granted, so a device whose alarm path could be entirely silent, whose Bluetooth detection is blind, or whose precise wipe deadline could never fire on time can never be armed. Disabling is always allowed.
- **Dashboard** — live threat-score hero meter, Protection master switch, and fail-closed Shield Status of each defense layer; Android-redacted or unavailable facts are shown as Unknown rather than secured.
- **Security Activity** — current threat score and each active violation category with occurrence counts and reasons.
- **Violations guide** — a searchable, filterable catalogue of every detection, plus a Protection Vectors overview of the shield architecture.
- **Settings** — required-permission checker, thresholds & timers, posture/tamper alarms, hardening & wipe scope, and a one-tap dry-run simulation harness (Wi-Fi, Bluetooth, USB) that injects synthetic breaches.
- **Paranoid Mode preset** — one tap enforces the strictest posture (wipe threshold 1, 1-minute safety-net, no grace window, strictest clock-skew tolerance) and arms the watchdog.
- **100% offline** — no `INTERNET` permission; nothing ever leaves the device.

## Screenshots

A step-by-step, picture-by-picture walkthrough of every screen lives in [`user-guide.md`](user-guide.md).

Regenerate the user guide's screenshots with `make screens`, `make screens-dark`, and `make mockups` (the app's FLAG_SECURE blocks `adb screencap`, so these use the emulator's own screenshot instead; `make mockups` wraps every screenshot in the SVG-designed Android phone frame).

## Architecture & Security Model

- **Zero Network Purity:** 100% offline application. `android.permission.INTERNET` is explicitly omitted from `AndroidManifest.xml`.
- **Dhizuku Device Owner Interop:** Executes privileged policy enforcement (`DevicePolicyManager`) via Binder calls without requiring factory resets.
- **Weighted Tiered Accounting:** Monitors 16 multi-vector signals (Wi-Fi transceiver, validated network, airplane mode, Bluetooth, Wi-Fi hotspot, NFC, USB tethering / host-link / data function, ADB and developer-options settings, OTG ethernet, system clock skew, SIM state, device-protection loss, monitor registration health) and maintains persistent threat streaks against configurable wipe thresholds. ADB and developer-options enforcement is verified through device-policy restrictions, and their settings are polled as well.
- **Self-Defense Audit:** Periodically checks DO status and package signature integrity. The expected signature is pinned inside the APK, so a rewritten and re-signed build can change it; this is a documented design limit (see `SECURITY.md`).
- **Dry-Run Harness:** Offline simulation mode for safe dry-run testing of threat triggers without destructive system resets.
- **Notification-Gated Arming:** The watchdog can only be *newly* enabled while the Armed PIN is usable, the app can post notifications, Bluetooth state can be read, and exact-alarm access is granted, so a device whose alarm path could be entirely silent, whose Bluetooth detection is blind, or whose precise wipe deadline could never fire on time is never armed. Notification, full-screen alarm or Bluetooth access revoked after arming raises an alarm.
- **Monotonic Deadlines:** Grace-wipe countdowns and PIN lockout run on a reboot-surviving monotonic clock, immune to manual wall-clock changes. The wipe countdown is armed as an exact alarm; a countdown that can no longer be armed exactly fails closed to an immediate wipe. The direct-boot-aware watchdog service starts at boot before the first unlock after a restart and runs a running countdown from a device-protected record of its deadline and mode; the detectors, the periodic audit and the alarm screens start at the first unlock.

## Violation matrix

Every monitored condition, its trigger, response tier, whether it shows the full-screen alarm, and whether it adds a threat point. Grouped by scoring group; the same catalogue is browsable in-app under **Guide → Violations**.

### Wireless

| Violation | Trigger | Tier | Alarm | Point | Notes |
|---|---|---|---|---|---|
| Wi-Fi transceiver enabled | The Wi-Fi transceiver is on — even with no network connected, with or without validated internet | LOG_ONLY | ✗ | ✗ | Audit-log only |
| Validated network | Any validated internet is present — Wi-Fi, cellular, ethernet or Bluetooth PAN | ALARM_STREAK | ✓ | ✓ | |
| Airplane mode off | Airplane mode is off — including if it was already off when monitoring started | ALARM_STREAK | ✓ | ✓ | |
| Bluetooth activity | Bluetooth is on — including if it was already on when monitoring started | ALARM_STREAK | ✓ | ✓ | Passive proximity events (device found / bond changed) are logged only |
| Wi-Fi hotspot on | The Wi-Fi hotspot is on — including if it was already on when monitoring started | ALARM_STREAK | ✓ | ✓ | One already on at the first armed start after an update raises the alarm at every start, without a point, until it read as off for about two minutes in a row |
| NFC turned on | NFC is on — including if it was already on when monitoring started | ALARM_STREAK | ✓ | ✓ | One already on at the first armed start after an update raises the alarm at every start, without a point, until it read as off for about two minutes in a row |

### USB

| Violation | Trigger | Tier | Alarm | Point | Notes |
|---|---|---|---|---|---|
| USB tethering (RNDIS) | USB tethering is enabled | ALARM_STREAK | ✓ | ✓ | |
| USB host link | A USB device enumerates as a host link (OTG) | ALARM_STREAK | ✓ | ✓ | Always enforced — a power-only charger or power bank is not a violation |
| USB data function | A USB data function is active — MTP, PTP, ADB, accessory, MIDI or another gadget function | ALARM_STREAK | ✓ | ✓ | Always enforced, independent of Block Debugging Features; power-only charge sessions don't trigger it |
| ADB enabled | ADB (USB debugging) is switched on | ALARM_STREAK | ✓ | ✓ | Ignored while Block Debugging Features is off |
| OTG ethernet attached | An ethernet network comes up (the adapter itself counts as a USB host link) | ALARM_STREAK | ✓ | ✓ | |

### System Tamper

| Violation | Trigger | Tier | Alarm | Point | Notes |
|---|---|---|---|---|---|
| Developer options on | Developer options are switched on | ALARM_STREAK | ✓ | ✓ | Ignored while Block Debugging Features is off |
| System clock changed | The system clock moves beyond the clock-skew tolerance (default 5 minutes) | ALARM_STREAK | ✓ | ✓ | |
| SIM state changed | A SIM card is present on a slot | ALARM_STREAK | ✓ | ✓ | |
| Device protection bypassed | A device-protection restriction or app block is missing, or self-defense fails | ALARM_STREAK | ✓ | ✓ | Ordinary posture findings are off by default; a tampered signature always follows the configured self-tamper response, and lost Device Owner authority always raises an alarm |
| Monitor registration failed | The network monitor's connectivity listener cannot be registered for a full minute — the fast detection path is down | ALARM_STREAK | ✓ | ✓ | Self-heals — retried with backoff every audit tick; the radio polls remain as a backstop |

### How scoring works

- **Threat points** — when a violation fires, its scoring group may claim **one point per 24-hour window**; repeated breaches of the same group within the window do not stack. The threat streak is the running sum of claimed points.
- **Wipe threshold** — the streak is measured against the configured wipe threshold (default **3**). At `streak ≥ threshold` the wipe path starts: an instant wipe, or a grace-window countdown if one is configured and can be armed as an exact alarm (otherwise it fails closed to an immediate wipe).
- **Response tiers** — `LOG_ONLY` records the event with no alarm or point; `ALARM` runs reactive hardening plus a full-screen alarm without scoring; `ALARM_STREAK` adds hardening + alarm + point; `INSTANT_WIPE` bypasses the streak entirely.
- **Streak reset** — the threat streak is reset only by deliberate owner or developer actions: the PIN-gated Clear Threat Streak button on the dashboard, the reset after a simulated wipe, or the dry-run simulation harness. There is no automatic reset.
- **Self-defense** — signature-tamper failures default to `INSTANT_WIPE` through `selfTamperTier`, independent of the streak. Device Owner authority that stays unreachable raises one `ALARM` per outage and never wipes.
- **Suppression** — ordinary posture findings (Device Protection Bypassed) are **off by default**: still detected and logged, but suppressed from alarm/point/wipe handling until enabled. Self-defense failures are separate and are never suppressed. ADB and developer-options violations are likewise silent while "Block Debugging Features" is off. USB data-transfer violations are never suppressed.

## Developer & Verification Workflows

Use the included [`Makefile`](./Makefile) to build, test, and verify the project:

```bash
# Assemble debug APK
make build

# Build release APK and print its SHA-256
make release

# Run unit test suite (JVM — includes the Robolectric tests)
make unit

# Run only one JVM unit test class/pattern
make unit-focused TESTS='*RadioStateDetector*'

# Run instrumented tests on a connected device/emulator
make android-test

# Run only one instrumented test class (or Class#method) on the connected
# device/emulator (fast iteration on one change)
make android-test-focused CLASS=com.airgate.service.WatchdogServiceInstrumentedTest

# Run Android lint
make lint

# Execute full phase verification gate (unit + lint + build)
make verify

# Build release APK and verify zero INTERNET permission
make verify-release

# Capture light / dark theme screenshots for the docs
make screens
make screens-dark

# Wrap all screenshots in the Android phone mockup (SVG-designed frame)
make mockups

# Re-wrap existing screenshots without recapturing (fast path for styling changes)
make mockups-only
```

## License

Airgate is free software released under the **GNU General Public License, version 3** (SPDX: `GPL-3.0-only`) — see `LICENSE`. You may run, study, modify, and redistribute it, provided any distributed copies or derivative works are offered to recipients under the same GPL-3.0 terms with their corresponding source.
