# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.8] - 2027-01-02

### Security

- A wipe countdown keeps the mode it started in, real or simulated, in the Keystore with its deadline. Editing the device-protected countdown record or putting back an older settings file cannot turn a real wipe into a simulated one or the reverse: the countdown is taken up and ends in the mode kept there, before the first unlock too, and the Dry-Run setting in force counts only when no mode was recorded anywhere. A failed NFC start that ends in an off state, or a start that never reads on within about five minutes, no longer holds the update exemption: off readings count again and the next on adds a point.
- A phone whose key was replaced under 0.1.3 or 0.1.4 keeps starting the tamper response after the update: those versions did not store the lost values again under the new key, so the values still fail their check and start the response again when they are read. They are not repaired silently, because that would hide a real edit.
- Airgate stores a protected heartbeat on every audit check, about every 10 seconds of awake time while the service runs and at each periodic alarm audit, with its timestamp and boot identity. While armed, a gap of more than two minutes of awake time since the last service heartbeat, a start after a reboot with no boot marker for that boot, or a heartbeat record that was changed or deleted starts the normal self-tamper response, and a start after Clear storage starts it with the default settings when Airgate's Device Owner blocks are still set. Normal process restarts and reboots explained by the boot marker start no response, a gap while paused starts none, deep sleep writes no heartbeat, and a refused heartbeat or boot marker write is kept in memory and retried at each audit check.
- After a restart the boot receiver starts the direct-boot-aware watchdog service at locked boot, before the first unlock: it takes up a running wipe countdown from its device-protected record, sets the grace-wipe alarm again for the time left or runs the wipe whose deadline has passed, and leaves the countdown clock save to the locked countdown service. The detectors, the periodic audit, the alarm screens and the self-defense audit start at the first unlock.
- The local-only Wi-Fi hotspot is kept apart from the tethered one, so an off broadcast of either no longer ends the other's episode or raises a second alarm. A radio whose exemption records cannot be stored or read is still scored: a fresh install whose first exemption writes are refused, or whose state anchor cannot be read, keeps the records in memory and writes them at each audit check, a manifest that cannot be read raises the alarm and leaves the point waiting until the record reads as not exempt, and a refused seen-off record is kept in memory so the radio is scored when it is on again.
- At the exact wipe alarm, a countdown whose stored mode was damaged or deleted no longer takes its mode from the device-protected record: it runs in the Dry-Run setting in force, and a damaged or deleted stored mode no longer cancels it as an earlier-version paused countdown. The device-protected record's mode is used only when the Keystore failed on the stored mode or the file recorded none for that countdown.
- A stored-value tamper found at a read is recorded as a pending response in the Android Keystore, outside the preferences file, so it survives a restart and a later write that replaces the changed value until the response is answered, and the file access the response defends against cannot remove it. A tamper found between reading the state and answering it keeps its mark, a refused mark or answer is retried at each audit check, and an install interrupted during the first setup is not read as pending.
- The streak score is cached with the bytes the protected write committed, so a key replacement between a write and a read-back no longer pairs the score with a lost mark. A refused write marks its values uncommitted until a later commit, so a refused clear to zero is not kept as a known value at a later key loss, and a PIN record is confirmed usable under the store write lock before it counts as in force.
- A threat point that cannot be stored while encryption is refused and reads still work is kept in memory for its scoring group and counts toward the Threat Limit with the stored score, so stored points plus kept points that reach the limit start the tamper response at once; kept points are stored again at each audit check, and repeated refused writes do not count toward the three failed checks that mark a Keystore outage. A PIN disarm, a stored pause and clearing the threat score drop the kept points, and a state-tamper or self-defense point counts kept points of other groups toward the limit.
- Unreadable NFC polls now end an NFC episode at any time, so NFC that was on, then unreadable for a long stretch, then announced as starting again is a new episode and raises its alarm and threat point when it reads on. The hotspot keeps its rule that a failed read neither raises nor ends its episode.
- The supply-chain check now requires the release audit before the first publish step with no build in between, counts a required CI or release command only when it is a complete command of a step that is not skipped or overridden, and fails when the CI gate step or a job can ignore a failure. It applies the release rules to every workflow job that has an environment or can write contents, rejects a token in workflow environment, and requires CodeQL to upload its results from a schedule or push trigger that selects the master branch without depending on a skipped job.
- A value changed or deleted outside the app after a refused write of the lost values no longer counts as answered by the response to the key loss: the retry stores it as lost and starts its own response, while a value written or removed through the app meanwhile is kept and starts no response.
- A wipe countdown whose deadline is recorded in the Keystore outside the settings file is taken up whenever the stored state is not a running countdown or a wipe, whatever deadline the settings file holds, and the recorded mode is kept when the stored mode is lost while paused. A disarm stores the ended deadline in the same settings write, so a Keystore record left from it runs no countdown, and a file write generation that could not be recorded is retried at the next audit check.
- A disarm whose settings could not be read is retried at the next paused audit check, and the uninstall and force-stop blocks are lifted off the main thread so a later arming write cannot overtake the lift. A waiting breach is kept as protected state across restarts, a protected value deleted behind the app and written again during a read starts the tamper response, and a removed manifest of a file already written is not rebuilt. A PIN tamper is latched under the store write lock, a failed protected removal puts the earlier values back so a wipe-retry marker on disk stays in force, a committed settings write whose read-back check fails is returned as written, and a refused pause says so.

### Fixed

- A long-lived Dhizuku connection revalidates device ownership on every call, so device ownership removed while the Dhizuku process stays alive is reported as unavailable instead of authorized.

## [0.1.7] - 2027-01-02

### Security

- A stored value that fails its check is read again under the write lock: when a write through the app replaced it, the value stored now is checked instead, and the tamper response starts only while the same failed value is still stored or the value stored now fails its check too. A value removed by a write through the app reads as absent, not as tampered, and a value deleted outside the app still starts the response. A lost PIN is confirmed under the same lock before it starts a response, so a PIN saved meanwhile is used and starts no response. Storing the loss of a replaced key and rewriting the clock record under the new key happen in one step, and a clock record whose check fails does not start the response while that loss is not stored yet.

## [0.1.6] - 2027-01-02

### Security

- A wipe countdown that only the deadline outside the settings file still holds is taken up from that deadline in the mode recorded for it, and in the mode of the Dry-Run setting in force only when no mode was recorded, so an earlier countdown's mode no longer decides a later one. Ending a countdown removes its stored mode, and a refused disarm restores it. While a lasting Keystore failure is being decided, a deadline outside the settings file that has its own recorded mode is taken up with that mode when the stored deadline cannot be read, before a new decision. The wipe alarm takes up such a countdown before it checks the state: at or after the deadline the wipe runs in the recorded mode, before it the alarm is set again for the time left, and while the deadline cannot be read the alarm is set again.
- An answered PIN loss, or an answered new PIN, stays answered across one Keystore failure and a disarm that follows before the next audit check, so one loss no longer starts a second tamper response. An answer whose write failed or was refused stays in force for the same PIN record and is written again, also when the PIN is given up for a new one, and a mark retried at a later check never overwrites a PIN saved meanwhile; an answer for an earlier state of the PIN does not answer a later loss. A mark that cannot be read is not taken as missing and is never overwritten: after a lost PIN no new PIN is saved while its answered mark cannot be read, and a refused give-up keeps the stored PIN and its answer. A momentary key error right after the PIN key returns no longer reads as a lost PIN, and a lost PIN whose record could not be checked while its key is gone counts as answered when the response is decided.

### Fixed

- The alarm's siren and vibration now start from the watchdog service as soon as an alarm is raised, so a breach, a wipe countdown and a refused wipe sound and vibrate even when the alarm screen does not come up. The alarm screen shares the same siren instead of starting its own, and the siren stops when the alarm is disarmed or acknowledged, when the alarm screen is closed, and when a wipe starts.

## [0.1.5] - 2026-12-29

### Security

- A Keystore key that is replaced after three failed audit checks starts one tamper response. The threat score, the violation records and the other values lost with the key no longer start it again when they are read after a disarm or a restart, and the settings and the threat score the running app had read stay in force. With Alarm + Streak the loss then adds one point to that score; a score the app had not read still counts as the highest Threat Limit. A later change of a stored value still starts the response. While the loss cannot be stored yet, the running app counts a value or score that fails its check as unreadable: no threat point is counted and no wipe or countdown starts or is cancelled because of it. As with a failing Keystore, three audit checks in a row that meet such a value start the tamper response. If the app restarts before the loss was stored, the lost values read as damaged and can start the response again.
- The list of the stored values is kept per preferences file, in step with every write, so a value that was deleted before the loss of a replaced key counts as deleted, the strictest reading, whichever repository stores the loss.
- The proof that the Keystore works and the read of the key run twice before a key is replaced or an Armed PIN counts as lost because of a damaged key. One failed read right after the proof no longer costs a healthy key.
- A wipe that the system refused and that waits to run again stays a real one, whatever Dry-Run says by then. A wipe or countdown decided meanwhile is a real one too. A disarm with the Armed PIN still cancels it. With Dry-Run on, a wipe is decided only once the app can read whether a refused one waits.
- A wipe countdown whose deadline passed while the Keystore kept failing ends in its stored mode, else in the mode of its device-protected record when the Keystore failed on the stored mode or the stored mode was never recorded, else in the Dry-Run setting in force then, also when the countdown could not be stored in the settings file; a paused countdown of an earlier version with no mode is cancelled, and a refused wipe waiting to run again is a real one.
- While the storage refuses writes, the clock of a running wipe countdown is kept in the Keystore, so the countdown keeps its time across a reboot then too. SECURITY.md lists what is not counted.
- An Armed PIN that could not be saved is no longer in force while the app keeps running. After a failed change the old PIN still unlocks and the new one does not. When the first save of a new PIN fails, after a lost PIN or on a new install, saving it again starts no tamper response, so a disarm with the new PIN is not followed by a second response to the same loss in that case either.

### Fixed

- The "Airgate Critical Security Alarms" notification category is now part of the alarm access requirement. While it is turned down or off in Android settings, Protection cannot be switched on, an armed phone raises one alarm, and "Allow Notifications" under Required permissions opens the category's settings.
- A failed Keystore read is no longer taken as a value. One failed key read no longer makes a PIN that still waits for its audit check read as lost, and no PIN is saved while that wait cannot be read. Clearing the streak and acknowledging an alarm treat a refused wipe that cannot be read as still waiting, and a disarm that cannot check that such a wipe was removed reports that it was not saved. A failed read at start no longer replaces the state the screens show. While the mode cannot be read, Home shows LIVE and the wipe screen shows a live wipe. Home, the wipe screen, Settings, the breach details screen and the full-screen alarm read again until they have the stored value.
- After a failed read of the stored state, the main screen reads it again, so a stored wipe shows its wipe screen once the read succeeds. Home reads the state and the threat score again in the same way.

## [0.1.4] - 2026-12-24

### Added

- The Wi-Fi hotspot and NFC are monitored like Bluetooth: either one that is on raises an alarm and adds a Wireless threat point, also when it was already on at the start, and shows in the wireless row of Shield Status. After an update from an earlier version, NFC or a hotspot that is already on raises an alarm at every start, whatever the alert limits, and adds no point until it read as off for about two minutes in a row, so a restart of the NFC service or a slow start of it adds none. Turned on again after that, it adds a point, and at Threat Limit 1 that starts the wipe. An NFC restart that sends no off broadcast while NFC stays on is not a new episode: it raises no second alarm and adds no point. NFC that announced a start and was not on for about two minutes, read as off or not readable, is a new episode when it is on again.

### Security

- A Keystore operation that fails is no longer read as tampering with the stored state. It starts the tamper response only when it fails on three audit checks in a row, so a single Keystore error no longer wipes an armed or paused phone. A changed, deleted or older stored value still starts the tamper response at once. A check of the stored file that a Keystore error interrupted runs again before the next write and at the next audit check, and settings read during a Keystore error are read again once it answers.
- A lost Armed PIN key starts the tamper response even when a new PIN is set before the next audit check.
- A Keystore key is deleted or created again only when the failure lasted three audit checks and the Keystore then proved that it works, by creating, reading, using and deleting a spare key. A Keystore that fails no longer costs a healthy key, and with it the stored PIN and settings. Keys that are really lost, also all of them at once, are created again, so a new PIN can be set.
- A new Armed PIN that could not be saved after the old one was lost no longer leaves a PIN that every try gets wrong. A disarm with the new PIN is no longer followed by a second tamper response for the same loss.
- An Armed PIN whose Keystore key was missing or damaged works again once the key can be read again. The PIN key is replaced only when a new PIN is set.
- A PIN set without the old one, or before an audit check saw that the old one was lost, stays marked until an audit check has answered it, also after a restart.
- A tamper response to a lost or replaced Armed PIN that an audit check could not decide, because stored values could not be read, is decided at a later audit check, also after a restart, after a new PIN was set or after the lost key came back.
- A wipe countdown taken up again after a restart stays real or simulated as it was started, whatever Dry-Run says by then, and keeps the time it had left, also when a breach is handled or the threat score is cleared before it is taken up. A breach that wipes at once then, with no grace window or without exact alarms, runs the wipe in the mode of that countdown.
- A stored value that cannot be read because the Keystore fails is no longer replaced by a default: nothing is stored from it, and no wipe or countdown starts or is cancelled because of it. The Armed PIN is then not treated as lost, and the screens offer to try again.
- A PIN try is counted before the PIN is checked. While the count cannot be saved, no PIN is checked and the screen says so. A refused try never starts the response to a failing Keystore.
- A wipe countdown that cannot be stored still ends in its wipe or in a disarm with the Armed PIN while the app runs, and is stored once storage works again. A threat point is stored together with its daily limit, so a point that could not be stored can be counted again the same day. A disarm that cannot clear the old deadline is refused, so that deadline cannot shorten a later grace window.
- A write that full storage refused is no longer read as an older copy of the settings file after a restart, so it starts no tamper response.
- A wipe countdown that could not be stored in the settings file runs on with the same deadline when the app or the phone restarts before storage works again, and a disarm with the Armed PIN ends it for good. Its deadline is kept in the Keystore for that, unless the storage is too full for the Keystore as well. An older copy of the settings file put back during a countdown still starts the tamper response, and no longer moves the deadline.
- A wipe countdown and its deadline are stored, and ended, in one write, so a write that is refused never leaves one without the other.
- Revoking notification, full-screen alarm or Bluetooth access after arming raises an alarm (no threat point).

### Fixed

- A stored value read at the moment it is written for the first time, or again after it was cleared, is returned as written and no longer counts as removed. A value that was removed or changed outside the app still starts the tamper response.
- A wipe countdown whose deadline could not be stored no longer stays stuck after a restart: it starts a full grace window again.
- A PIN-verified wipe cancel that could not be stored says so and keeps the countdown, instead of showing the wipe as cancelled.
- The marker of a refused wipe counts only while the app has it recorded. A marker that was removed starts no wipe and does not keep the alarm open after a disarm.
- A wipe deadline that cannot be read no longer starts a new grace window over a running countdown: the first deadline stands.
- A settings change that could not be stored, a pause included, is no longer shown as made: the stored settings stay in force. The periodic audit and the uninstall and force-stop blocks stay until a pause is stored.
- A wipe that waits for its decision after a breach at the Threat Limit is dropped by a stored pause and by a disarm with the Armed PIN, also when the watchdog is armed again before the next audit check.
- A breach that reaches the Threat Limit while its point cannot be stored is decided at a later audit check, once the point can be stored.
- Turning the Paranoid Mode preset off keeps Dry-Run, Device Protection Bypassed alarms and Include FRP Reset Data as they were (it reset them to their defaults, turning Dry-Run on).
- At 200 % font a dialog title on a narrow screen no longer breaks inside a word, and the line under the score on Home stays inside the ring.
- While an alarm is pending, Security Activity says "Alarm Pending" instead of "All Clear", "At Risk" or "Paused".
- The alarm screen offers "Disarm & Cancel Wipe" for every running countdown, and a disarm that did not go through says "The wipe was not cancelled" only when a wipe is pending.
- Home shows "LIVE" during a countdown that started live and while a refused wipe waits to run again, also after Dry-Run was turned on.
- The wipe screen no longer promises a "zero-fill overwrite": it says that a factory reset erases all data in internal storage, and lists Factory Reset Protection data only when it is included.

### Changed

- CI runs on every change and reports one `CI passed` check. The Release workflow runs the full CI on the tagged commit and signs nothing unless it passes.
- CodeQL scans the Kotlin code with a real build, the workflows and the Python tools every night.
- The supply-chain check fails when Gradle dependency verification is set to anything but strict (property, start flag or build code), when the verification metadata trusts artifacts or ignores keys, and when the app or settings dependency lock is missing.

### Security

- A changed boot count within one boot is no longer taken as a reboot by the clock that times countdowns, scoring windows and PIN lockouts. Reboots are told apart by the kernel's boot id, which apps cannot change. Without a readable boot id, a reboot is seen only when the uptime went back, and a reboot not seen ends a deadline later, never earlier.
- The safety-net audit is scheduled again on every service start and when "Alarms & reminders" is turned on again, at the time it was due or sooner. A registered PendingIntent was taken as a pending alarm, so after "Alarms & reminders" was turned off the periodic audit could stop.
- A validated network or USB data session that comes up while the watchdog is paused is reported once it is armed again (it was reported only after it dropped and came back, or after a restart).
- A clock change made while the app was not running is reported on the next audit tick, not only at the next clock broadcast.

## [0.1.3] - 2026-12-21

### Fixed

- The live wipe screen is headed by the mode of the wipe that ran, so a real wipe is no longer headed "DRY-RUN SIMULATION MODE" when Dry-Run is turned on afterwards.
- Home no longer shows "ARMED COMPLIANT" while protection is paused.
- The Guide no longer shows "Network & Connectivity: Active" next to "0 Layers Active".
- The service notification, breaches card, Guide hero and post-wipe alarm text state the protection and mode in effect, not a state that does not apply.

## [0.1.2] - 2026-12-21

### Security

- The clock that times countdowns, scoring windows and PIN lockouts keeps a floor in the Android Keystore. An older clock record put back is detected and starts the tamper response, and the clock never moves back below the floor, so a running wipe countdown is no longer postponed.
- A deleted or unreadable threat score reads as the highest Threat Limit and starts the tamper response (it read as 0, which reset the accumulated score). After a transient Keystore error the stored score is read again.

### Documentation

- SECURITY.md lists the limits of the clock floor: an older clock record from less than one floor step earlier (15 minutes, or 1 minute once a deadline is set) is not detected.

## [0.1.1] - 2026-12-20

### Security

- The Armed PIN is keyed to an Android Keystore key and derived with 600,000 PBKDF2-HMAC-SHA256 rounds (was 120,000). A lost PIN key never locks the app out. The clock anchor is authenticated with a Keystore MAC.
- Every change that weakens an armed watchdog asks for the Armed PIN, including pausing it and lifting the debugging block.
- Scoring, alert-limit and PIN lockout records and the pending wipe deadline are protected records. The wipe deadline is read and written under one lock and kept outside the preferences file, with no plain fallback.
- A deleted or unreadable Armed value keeps the watchdog armed, and the live-armed marker wins over readable stored flags. An unreadable Dry-Run value reads as Dry-Run on.
- An older copy of the protected settings file is detected and starts the tamper response.
- A wipe the system refuses is retried by the audit once the Device Owner answers. The settings poll reports USB debugging, developer options and a SIM card already present.
- Uninstall, force stop and clear storage are blocked for Airgate alone, and only while armed (0.1.0 blocked app control for every app). Lost Device Owner authority raises one alarm per outage and never wipes. A started wipe cannot start another countdown or wipe.

### Fixed

- Protected writes started on the main thread, read-path repairs and detector broadcasts run off the main thread. Settings are saved on pause.
- The config, security state and manifest caches are each published as one value, and the config is built under the write lock.
- A wipe countdown that starts while the streak is cleared is kept. A countdown left paused by 0.1.0 is cancelled on update.
- An unreadable manifest no longer reports a refused wipe, and a deleted refused-wipe marker reads as pending.

### Changed

- CI pins every action to a commit SHA and verifies the Gradle distribution, dependencies, Android SDK packages and Robolectric runtime jars by checksum. The release audit fails closed.
- Releases are built, signed, verified and published by the Release workflow on a `v*` tag.

### Documentation

- SECURITY.md lists the design limits: the in-APK signature pin, trust in the Android Keystore, and when the uninstall block applies.

## [0.1.0] - 2026-08-18

### Added

- **Always-on watchdog** — a foreground service (`WatchdogService`) driving four detectors (network, radio state, USB, system settings). System broadcasts catch most events instantly; a 10-second poll audits the rest and reads live Bluetooth/airplane-mode state so radios already on when monitoring starts are still detected. The connectivity listener self-heals and raises a `MONITOR_REGISTRATION_FAILED` violation instead of failing silently.
- **14 violation signals** across three scoring groups — Wireless, USB, and System Tamper — with per-signal trigger, response tier, and alarm/point behavior.
- **Weighted tiered accounting** — at most one threat point per scoring group per 24-hour window; persistent streak measured against a configurable wipe threshold (default 3).
- **Four response tiers** — `LOG_ONLY`, `ALARM`, `ALARM_STREAK`, and `INSTANT_WIPE`; self-defense failures route through `INSTANT_WIPE` by default.
- **Grace countdown** — optional delay before a wipe, running on a reboot-surviving monotonic clock and armed as an exact alarm; if exact-alarm access is lost the app fails closed to an immediate wipe.
- **Full wipe scope** — factory reset, optionally including FRP data, with honest result tracking (`ACCEPTED` / `SIMULATED` / `REJECTED`).
- **Dry-Run mode (default ON)** — every destructive action is simulated until deliberately going live.
- **Armed PIN lock** — PBKDF2-HMAC-SHA256 (120,000 rounds, per-install salt), 5-attempt lockout with exponential backoff on a monotonic clock; PIN and settings encrypted at rest in the Android Keystore.
- **Arming gate** — the watchdog can only be enabled while the PIN, notifications, Bluetooth-read access, and exact-alarm access are all usable; disabling is always allowed.
- **Reactive hardening** — on breach, re-asserts airplane mode and Device Owner restrictions.
- **Self-defense audit** — periodically verifies the Dhizuku Device Owner package, admin component, and signing certificate, pinning the app's own signature against compromise.
- **Block Debugging Features** — a single toggle governs ADB/developer-options enforcement; USB data transfer is always enforced.
- **Dashboard, Security Activity, Violations guide, and Settings** screens with a live threat-score hero meter, fail-closed Shield Status, and required-permission checker.
- **Paranoid Mode preset** — one tap enforces the strictest posture and arms the watchdog.
- **100% offline** — no `INTERNET` permission; nothing ever leaves the device.

[Unreleased]: https://github.com/heyaibi/airgate/compare/v0.1.8...HEAD
[0.1.8]: https://github.com/heyaibi/airgate/releases/tag/v0.1.8
[0.1.7]: https://github.com/heyaibi/airgate/releases/tag/v0.1.7
[0.1.6]: https://github.com/heyaibi/airgate/releases/tag/v0.1.6
[0.1.5]: https://github.com/heyaibi/airgate/releases/tag/v0.1.5
[0.1.4]: https://github.com/heyaibi/airgate/releases/tag/v0.1.4
[0.1.3]: https://github.com/heyaibi/airgate/releases/tag/v0.1.3
[0.1.2]: https://github.com/heyaibi/airgate/releases/tag/v0.1.2
[0.1.1]: https://github.com/heyaibi/airgate/releases/tag/v0.1.1
[0.1.0]: https://github.com/heyaibi/airgate/releases/tag/v0.1.0