# Airgate in Clear Air: Spec

Source of truth for implementers. Skin only (UI only): no change to behaviour, defaults, ranges, timeouts, navigation, PIN gates, warnings or copy, except the Use System Colors hint (see Decisions). Code paths are under `app/src/main/java/com/airgate/`; file:line references are at commit 931ddaf.

Frames: `png/<day|night>-<id>.png`, 412 x 915 dp at scale 1.75 (`*-big.png`: 360 x 740 dp, 200 % font). The frames were drawn from commit 9e16e02: they fix layout, colour, type and spacing, not wording.

## Decisions (2026-12-22)

- Clear Air colours replace the #0055EA brand accent. The Use System Colors hint reads "Keep Airgate's Clear Air colors, or follow the device theme colors (Android 12+)."
- The wipe screen keeps its crimson and amber palette, redrawn with Clear Air type, shapes and spacing.
- Every string and state label comes from the current code, not from the frames (see "Frames with older wording").
- Both OFL fonts, Archivo and JetBrains Mono, are bundled in the APK.

## Decisions: design gaps (2026-12-22)

- Decision (2026-12-22): a status colour says what is verified. Confirmed = vault on vaultWash. Problem, unknown included = rose on roseWash. Neutral (paused, checking, zero, not exempt) = ink2 on raised. Warning (points below the threshold) = sparkText on sparkWash. Every status keeps its word.
- Decision (2026-12-22): Home Shield Status pills take their tone from the layer's `isOk`, never from the word: true = confirmed, false = problem. The placeholder shown before the first check ("Unknown") is a problem, as `isOk` is false.
- Decision (2026-12-22): Guide pills: "Active" confirmed; "Paused" neutral; "Checking…" neutral; a shield layer's word takes the Home tone from its `isOk`; a layer with no status ("Unknown") is a problem. The layer count pill is neutral while "Checking…" and at "0 Layers Active", confirmed from 1.
- Decision (2026-12-22): dial pill: "PAUSED" is neutral. "ALARM ACTIVE", "COUNTDOWN WIPE" and "WIPING" are problem at any score. "ARMED COMPLIANT" follows the score mapping. Dial digit and meter follow the score mapping in every state, paused included.
- Decision (2026-12-22): Security Activity pill: "Paused" neutral; "All Clear" confirmed; "At Risk" follows the score mapping (warning below the threshold, problem at it), as frame `activity` draws. The "At Risk = rose" word list applies to Shield Status rows.
- Decision (2026-12-22): every `ColorScheme` slot is set from a token, per the table "Colour slots"; none keeps a Material baseline value. `surfaceTint` equals `surface` (never `Color.Transparent`, which composites as black).
- Decision (2026-12-22): with "Use System Colors" on, `ink3` = the dynamic scheme's `outline`, `spark` = its `tertiary`, `scrim` = its `scrim`, and `surfaceTint` = its `surface`.
- Decision (2026-12-22): dialog dim: the dialog window's dim amount is 0.28 in day and 0.45 in night. `AlertDialog` does not read `ColorScheme.scrim`; these values give the frames' dimmed paper within 2 levels per channel. The `scrim` slot holds the token colour without alpha.
- Decision (2026-12-22): dialog scroll: the body text, the PIN field and its error or lockout line scroll together; title and actions stay fixed. A new error or lockout line is scrolled into view.
- Decision (2026-12-22): dialog fade: a 16 dp gradient from transparent to the dialog container colour at the bottom edge of the scroll region, drawn only while that edge cuts the body text and content remains below. It is never drawn over the PIN field, the error line or the lockout line. A dialog that fits has no fade, also where its frame draws one.
- Decision (2026-12-22): dialog confirm capsules are primary, as the frames draw, except "Yes, Go Live" and "Reset Defaults" (danger). "Acknowledge" and "Disarm" in the Capsule danger list are the alarm banner and alarm screen capsules, not the dialog buttons.
- Decision (2026-12-22): permission buttons are quiet small capsules whether the permission is granted or missing; the pill carries the state.
- Decision (2026-12-22): the Switch stays the only click target of its row. "Whole row is toggleable" does not apply; the Switch keeps a 48 dp touch target.
- Decision (2026-12-23): the disabled Capsule label is `ink2` and the off Switch border and knob are `edge`, not the `ink3` of the Components table, which reaches only 2.99:1 on raised by day.
- Decision (2026-12-23): while an alarm is pending (`getPendingAlarm() != null`) the Home dial pill and the Security Activity pill are rose, at any score and while paused; their words, the dial digit, the meter and the bar do not change.

## Frames with older wording

Day and night alike. Where a frame and the code differ, build the code.

| Frames | Frame shows | Current code |
|---|---|---|
| guide-vectors, guide-vectors-2 | "Every wireless, wired, and software pathway into your device is locked down and continuously audited." | "Each layer below shows its current state." |
| guide-vectors, guide-vectors-2 | "0 Layers Active" beside Network & Connectivity "Active" | Network is "Active" and counted while protection is on, "Paused" and not counted while it is off, "Checking…" while unknown; the singular is "1 Layer Active" |
| wipe-live, wipe-live-2, wipe-live-big | status strip "DRY-RUN SIMULATION MODE" | "LIVE WIPE MODE" for a live wipe |
| dashboard, dashboard-2, dashboard-big, dashboard-clean, dashboard-alarm, dashboard-alarm-big, dashboard-countdown, snackbar, snackbar-blocked, dlg-clear-streak, dlg-ack, dlg-ack-wipe, dlg-pin-locked | dial pill "ARMED COMPLIANT" above "Protection Paused" | "PAUSED" while protection is off and the state is ARMED_COMPLIANT |

Not drawn, because the code added them later:

- Security Activity with protection off and below the threshold: pill "Paused", sentence "No threat points are recorded. Protection is paused." (`activity-empty` and `activity-inactive` show the protection-on wording).
- A disarm that could not be saved: "The wipe was not cancelled: the disarm could not be saved. Enter your Armed PIN again." as a Home snackbar, and as a Toast on the alarm screen (system-drawn).

The wipe actions card is titled "Simulated Destructive Actions" in a dry run and "Destructive Actions" for a live wipe.

## Screens (code to frame ids)
| Screen | Code | Frame ids |
|---|---|---|
| Create / Enter Armed PIN | ui/screens/AuthPinScreen.kt:65 | setup, setup-error, lock, lock-error, lock-locked, lock-unreadable, setup-reprovision |
| Home | ui/screens/DashboardScreen.kt:86 | dashboard, dashboard-2, dashboard-clean, dashboard-armed, dashboard-alarm, dashboard-countdown, snackbar, snackbar-blocked |
| Dial card | ui/components/DashboardThreatScoreCard.kt:46 | all dashboard frames |
| Protection switch | ui/components/MasterActivationCard.kt:51 | dashboard-armed, dlg-pause |
| Shield status | ui/components/ShieldStatusCard.kt:37, FriendlyStatusRow.kt:39 | dashboard |
| Alarm banner | ui/components/PendingAlarmBanner.kt:47 | dashboard-alarm, dashboard-countdown, dlg-ack, dlg-ack-wipe |
| PIN dialogs | ui/components/PinVerifyDialog.kt:62, PausePinDialog.kt:29 | dlg-clear-streak, dlg-pause, dlg-ack, dlg-unblock, dlg-weaken, dlg-current-pin, dlg-alarm*, dlg-wipe-reset, dlg-pin-locked |
| Security Activity | ui/screens/BreachDetailsScreen.kt:49, ThreatScoreHeroCard.kt:45, ViolationGroupCard.kt:56, BreachDetailsEmptyState.kt:39 | activity, activity-2, activity-empty, activity-inactive |
| Guide, vectors | ui/screens/GuideScreen.kt:50, ProtectionVectorsContent.kt:59 | guide-vectors, guide-vectors-2 |
| Guide, violations | ui/screens/ViolationGuideContent.kt:188, ViolationGuideItem.kt:55, ViolationGuideLegendCard.kt:41 | guide-violations, guide-violations-2, guide-nomatch |
| Settings | ui/screens/SettingsScreen.kt:90 and cards RequiredPermissionsCard.kt:62, MasterControlsCard.kt:52, PostureTamperAlarmsCard.kt:27, PinSecurityCard.kt:36, ThresholdsTimersCard.kt:29, HardeningWipeScopeCard.kt:39, DeveloperTestingCard.kt:47 | settings, settings-2..8, settings-granted |
| Settings dialogs | SettingsScreen.kt (AlertDialog blocks) | dlg-required, dlg-pin-required, dlg-bluetooth, dlg-exact, dlg-dryrun, dlg-reset |
| Change PIN | ui/screens/PinManagementScreen.kt:74 | pin-change, pin-change-error, dlg-current-pin, pin-success |
| Alarm | ui/alarm/AlarmActivity.kt:263 | alarm, alarm-countdown, dlg-alarm, dlg-alarm-countdown |
| Wipe | ui/screens/SimulatedWipeScreen.kt:48, WipeStatusStrip.kt:43, WipeActionsPanel.kt:44, WipeBeacon.kt:43, ThreatScoreMeter.kt:42 | wipe, wipe-2, wipe-live, wipe-live-2, dlg-wipe-reset |
| Mode label | ui/components/ModeLabel.kt:42 | top bar of every Home frame |
| Bottom bar | ui/components/QuickActionsBottomBar.kt:46 | all tabbed frames; disabled on the lock screens |

Not redrawn (system-drawn): notification shade entries (engine/AlarmNotifier.kt), Toasts of the Developer testing buttons, Android permission and Dhizuku grant dialogs.

## Tokens
Name, day, night. `edge` day is #8B838F, not the `ink3` value #8E8692, which reaches only 2.99:1 on raised.

| Token | Day | Night |
|---|---|---|
| paper | #FBF6EC | #151317 |
| island | #FFFDF8 | #1F1C22 |
| raised | #F2ECE0 | #2A262E |
| hairline | #E6DDCC | #36313B |
| ink | #2B2530 | #F5EFE4 |
| ink2 | #665E6B | #ABA3AE |
| ink3 | #8E8692 | #8A828D |
| edge | #8B838F | #8A828D |
| primary / onPrimary | #2B2530 / #FBF6EC | #FBF6EC / #2B2530 |
| spark | #F2A14A | #F2A14A |
| sparkText / sparkWash | #94500C / #FAE8D2 | #F2A14A / #382A1F |
| vault / vaultWash | #2A56A8 / #E6EAF2 | #8DBBFF / #232B3B |
| rose / roseWash / onRose | #B3261E / #F8E1DE / #FFFDF8 | #FF8A80 / #3A1F22 / #2B2530 |
| scrim | rgba(43,37,48,.34) | rgba(5,4,6,.58) |
| wipe backdrop top/bottom, container, panelBorder, beacon | #7F1D1D, #4A0E0E, #991B1B @60%, #FCA5A5 @28%, #FBBF24 | same (WipePalette in Theme.kt, kept) |

Status mapping (replaces secondary / tertiary / error of Theme.kt): 0 points = vault; 1 to threshold-1 = sparkText; at threshold or WIPING = rose. DRY pill = vault on vaultWash; LIVE = rose on roseWash. Required, Exposed, At Risk, Unavailable = rose on roseWash; Active, Granted = vault on vaultWash; Not exempt = ink2 on raised.

Compose mapping: replace `LightColorScheme`/`DarkColorScheme` with a Clear Air palette: background=paper, surface=island, surfaceVariant=raised, onSurface=ink, onSurfaceVariant=ink2, outline=edge, outlineVariant=hairline, primary=primary, onPrimary=onPrimary, error=rose, errorContainer=roseWash, onError=onRose, tertiary=sparkText, tertiaryContainer=sparkWash, secondary=vault, secondaryContainer=vaultWash. "Use System Colors" keeps today's `dynamic*ColorScheme` branch.

### Colour slots

| ColorScheme slot | token | day | night |
|---|---|---|---|
| primary | primary | #2B2530 | #FBF6EC |
| onPrimary | onPrimary | #FBF6EC | #2B2530 |
| primaryContainer | raised | #F2ECE0 | #2A262E |
| onPrimaryContainer | ink | #2B2530 | #F5EFE4 |
| inversePrimary | onPrimary | #FBF6EC | #2B2530 |
| secondary | vault | #2A56A8 | #8DBBFF |
| onSecondary | onRose | #FFFDF8 | #2B2530 |
| secondaryContainer | vaultWash | #E6EAF2 | #232B3B |
| onSecondaryContainer | vault | #2A56A8 | #8DBBFF |
| tertiary | sparkText | #94500C | #F2A14A |
| onTertiary | onRose | #FFFDF8 | #2B2530 |
| tertiaryContainer | sparkWash | #FAE8D2 | #382A1F |
| onTertiaryContainer | sparkText | #94500C | #F2A14A |
| background | paper | #FBF6EC | #151317 |
| onBackground | ink | #2B2530 | #F5EFE4 |
| surface | island | #FFFDF8 | #1F1C22 |
| onSurface | ink | #2B2530 | #F5EFE4 |
| surfaceVariant | raised | #F2ECE0 | #2A262E |
| onSurfaceVariant | ink2 | #665E6B | #ABA3AE |
| surfaceTint | island | #FFFDF8 | #1F1C22 |
| inverseSurface | primary | #2B2530 | #FBF6EC |
| inverseOnSurface | onPrimary | #FBF6EC | #2B2530 |
| error | rose | #B3261E | #FF8A80 |
| onError | onRose | #FFFDF8 | #2B2530 |
| errorContainer | roseWash | #F8E1DE | #3A1F22 |
| onErrorContainer | rose | #B3261E | #FF8A80 |
| outline | edge | #8B838F | #8A828D |
| outlineVariant | hairline | #E6DDCC | #36313B |
| scrim | scrim | #2B2530 | #050406 |
| surfaceBright | island | #FFFDF8 | #1F1C22 |
| surfaceDim | raised | #F2ECE0 | #2A262E |
| surfaceContainer | paper | #FBF6EC | #151317 |
| surfaceContainerHigh | island | #FFFDF8 | #1F1C22 |
| surfaceContainerHighest | raised | #F2ECE0 | #2A262E |
| surfaceContainerLow | island | #FFFDF8 | #1F1C22 |
| surfaceContainerLowest | island | #FFFDF8 | #1F1C22 |
| primaryFixed | raised | #F2ECE0 | #2A262E |
| primaryFixedDim | raised | #F2ECE0 | #2A262E |
| onPrimaryFixed | ink | #2B2530 | #F5EFE4 |
| onPrimaryFixedVariant | ink2 | #665E6B | #ABA3AE |
| secondaryFixed | vaultWash | #E6EAF2 | #232B3B |
| secondaryFixedDim | vaultWash | #E6EAF2 | #232B3B |
| onSecondaryFixed | vault | #2A56A8 | #8DBBFF |
| onSecondaryFixedVariant | vault | #2A56A8 | #8DBBFF |
| tertiaryFixed | sparkWash | #FAE8D2 | #382A1F |
| tertiaryFixedDim | sparkWash | #FAE8D2 | #382A1F |
| onTertiaryFixed | sparkText | #94500C | #F2A14A |
| onTertiaryFixedVariant | sparkText | #94500C | #F2A14A |

## Type
| Role | Family | Weight | sp (size/line) | Tracking |
|---|---|---|---|---|
| display | Archivo, width 114 | 700 | 30/34 | -0.03 em |
| titleL | Archivo 114 | 700 | 20/25 | -0.02 |
| rowT, button | Archivo 114 | 600 | 15/20, 15.5/20 | 0 |
| body | Archivo, width 92 | 400 | 15/22 | 0 |
| small | Archivo 92 | 400 | 13/18 | 0 |
| label | Archivo 92 | 600 | 13/18 | 0 |
| tab | Archivo 92 | 600 (700 active) | 11/13 | 0 |
| eyebrow | Archivo 92, uppercase | 600 | 11/14 | +0.09 em |
| meta | JetBrains Mono | 500 | 12/16 | 0 |
| value | JetBrains Mono | 600 | 15/20 | 0 |
| score digit | JetBrains Mono | 300 | 52/56 | -0.04 em |
| input | JetBrains Mono | 400 | 15/24 | 0 |
Fonts: `fonts/archivo_variable.ttf` (variable, wght 100-900, wdth 62-125), `fonts/jetbrains_mono_variable.ttf` (variable, wght 100-800); both SIL OFL 1.1 (`fonts/OFL-Archivo.txt`, `fonts/OFL-JetBrainsMono.txt`); bundle as app resources (about 0.9 MB). Section labels in code are ALL CAPS strings today; keep them (Eyebrow style uppercases).

## Space, shape, size (dp)
Spacing 4, 8, 12, 16, 20 (screen gutter), 24, 32. Radius: island 24, dialog 28, field 16, note 16, segmented track 14 / segment 11, capsule and pill 50%, brand tile 12, emblem 16. Sizes: status bar 40 (system), top bar 64, back button 48, tab bar 58 (diamond 6, icon 23), capsule 56, small capsule 44 (touch 48), field 56, switch 46 x 28 (knob 18), slider track 4 / thumb 22 / touch 40, dial 168 with 10 stroke, emblem 56, alarm ring 88, wipe beacon 92. Surfaces are flat: no elevation, no shadow; an island has a 1 dp hairline.

## Components
| Component | Anatomy and states |
|---|---|
| Island | column gap 14, padding 16, radius 24, island fill, hairline. Eyebrow then a hairline rule. Variants: wash (roseWash, for the alarm banner), bad (1.5 dp rose border, permissions card while missing), quiet (raised fill, Developer testing), dim (transparent, inactive category). |
| Capsule | primary ink fill, onPrimary label, min height 56, pressed scale 0.98. quiet = raised fill + ink label; line = 1.5 dp edge outline (harness buttons); danger = rose fill (Clear Threat Streak, Acknowledge, Disarm, Yes Go Live, Reset Defaults); disabled = raised + ink3, not clickable. Small = 44 high, 22 dp side padding. |
| Switch | 46 x 28 track; off = raised fill, 1.5 dp ink3 border, ink3 knob left; on = primary fill, onPrimary knob right. Whole row is toggleable (as today the Switch only; keep the Switch the click target). |
| Stop slider | hairline track, ink fill to the thumb, ink thumb 22 with a 4 dp island halo (no shadow), 3 dp ink3 stops only when 10 or fewer values. Ranges, steps and labels exactly as ThresholdsTimersCard.kt:29. |
| Segmented | raised track, selected segment = primary fill (no inset shadow). Self-Tamper Response: "Instant Wipe", "Alarm + Streak". |
| Tabs (Guide) | rowT labels, 1 dp hairline rule, 2 dp ink rule under the selected tab. |
| Filter chip | 36 high, capsule, hairline border; selected = primary fill, onPrimary label. |
| Field | label above (label style, ink2), raised fill, 1.5 dp edge border, focus 2 dp ink, error 2 dp rose with a rose helper line led by a 16 dp alert glyph. Masked digits, number keyboard as today. |
| Dialog | scrim, island at radius 28, padding 24, titleL, body in ink2, PIN field + error line, actions right: text action "Cancel" + small capsule (danger for destructive). Locked state replaces the field with the rose lockout line and disables the capsule. |
| Pill | 4 x 10 padding, label style, wash fill; text words are never dropped (colour is not the only signal). |
| Note | raised or wash fill, 16 radius, 20 dp glyph + body text. |
| Tab bar | paper fill, 1 dp hairline top, four tabs (Home, Activity, Settings, Guide), active = ink label (700) + 6 dp spark diamond above the icon; icons Clear Air outline 1.75 stroke. On the lock screens the tabs are disabled (45 % opacity), as today. |
| Snackbar | fill = `inverseSurface` (day #2B2530, night #FBF6EC), text = `inverseOnSurface` in small (13/18), radius 16, padding 16 x 14, 12 dp from the screen sides and above the tab bar, flat (no shadow), one or two lines, no action, no dismiss icon, Material minimum height and Short duration kept. Same look for every message. |

## Icons

Clear Air outline family: 24 x 24 grid, stroke 1.75, round caps and joins, no fill, tinted with the content colour. Each icon replaces the Material icon named beside it.

| Icon | Replaces | SVG elements |
|---|---|---|
| home | `Icons.Filled.Home` | `<path d="M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-4v-6h-6v6H5a1 1 0 0 1-1-1z"/>` |
| shield | `Icons.Filled.Shield` | `<path d="M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6z"/>` |
| gear | `Icons.Filled.Settings` | `<path d="M4 8h9m4 0h3M4 16h3m4 0h9"/><circle cx="15" cy="8" r="2"/><circle cx="9" cy="16" r="2"/>` |
| warn | `Icons.Filled.Warning` | `<path d="M12 4l9 16H3zM12 10v5M12 17.5v.1"/>` |
| back | `Icons.AutoMirrored.Filled.ArrowBack` | `<path d="M19 12H5M11 6l-6 6 6 6"/>` |
| lock | `Icons.Filled.Lock` | `<rect x="5" y="11" width="14" height="9" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>` |
| lockreset | `Icons.Filled.LockReset` | `<rect x="9" y="11" width="6" height="5" rx="1"/><path d="M10 11V9.5a2 2 0 0 1 4 0V11M4.5 12a7.5 7.5 0 1 0 2.4-5.5M4 4v4h4"/>` |
| alert | new: leads an error line | `<circle cx="12" cy="12" r="8.5"/><path d="M12 8v5M12 16v.1"/>` |
| check | `Icons.Filled.CheckCircle` | `<circle cx="12" cy="12" r="8.5"/><path d="M8.5 12.3l2.4 2.4 4.6-5"/>` |
| search | `Icons.Filled.Search` | `<circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/>` |
| x | `Icons.Filled.Clear` | `<path d="M6 6l12 12M18 6L6 18"/>` |
| up | `Icons.Filled.ExpandLess` | `<path d="M6 15l6-6 6 6"/>` |
| down | `Icons.Filled.ExpandMore` | `<path d="M6 9l6 6 6-6"/>` |
| wifi | `Icons.Filled.Wifi` | `<path d="M3 9a14 14 0 0 1 18 0M6 12.5a9 9 0 0 1 12 0M9 16a4.5 4.5 0 0 1 6 0M12 19v.1"/>` |
| plane | `Icons.Filled.AirplanemodeActive` | `<path d="M12 3c.8 0 1.4.8 1.4 1.8V9l7 4v2l-7-2v4l2 1.5V20l-3.400-1-3.4 1v-1.500L10.600 17v-4l-7 2v-2l7-4V4.800C10.600 3.800 11.200 3 12 3z"/>` |
| usb | `Icons.Filled.Usb` | `<path d="M12 4v15M9 7l3-3 3 3M12 16l-5-3v-3M12 13l5-3V8"/><circle cx="12" cy="20" r="1.5"/>` |
| shieldbang | `Icons.Filled.GppMaybe` | `<path d="M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6zM12 8v5M12 16v.1"/>` |

## Screen notes (top to bottom; gaps 16 unless stated)
- **Gate (AuthPinScreen, PinManagementScreen)**: emblem 56, display title, body, fields gap 14, error lines, [setup/change: note with shield glyph], capsule. Content vertically centred, 24 gutter, scrolls on small phones. Back arrow only on Change PIN.
- **Home**: top bar = brand tile 36 (launcher icon on #1E1B4B), "Airgate" rowT, "Air-Gapped Shield" meta, mode pill. Then [alarm banner], dial island, Protection island (title in titleL 20, switch), Shield Status island (rows: title rowT, subtitle small, pill; hairline between), Clear Threat Streak capsule (danger; disabled "Streak Cleared (0 pts)").
- **Activity**: back + title "Security Activity"; meter island (score in JetBrains Mono 300 38, "/ 3 pts", pill, 8 dp bar, sentence); eyebrow; group islands (title rowT, "Detected today", "+1 pt" pill, hairline, entries with 6 dp dot, count in value style); inactive groups dim with "0 pts"; text action "What triggers a violation?".
- **Guide**: tabs; vectors = hero island + Defense Layers island (disc 40 with glyph, title, explanation, pill); violations = search field (52), chip row (horizontal scroll), legend (collapsible, quiet island), group heading with glyph, items as islands (title, Alarm/Log only and 1 pt/No pt pills, trigger, note).
- **Settings**: Required Permissions island (bad border while anything is missing), System Colors island, Master Preferences, Posture & Tamper Alarms, PIN Security, Thresholds & Timers, Hardening & Wipe, Developer & Offline Testing (quiet), Done capsule, "Reset to factory defaults" rose text action. Each permission row: name rowT + pill, hint small, quiet small capsule(s). Battery optimization uses the neutral pill words "Exempt" / "Not exempt".
- **Alarm**: paper, centred ring 88 (roseWash, rose 1 dp, shield-alert glyph 44), eyebrow category in rose, display title, body ink2, danger capsule pinned at the bottom, footnote small ink2. No tab bar (as today the alarm is its own activity).
- **Wipe** (decision 2 option A): crimson gradient in both themes, status strip, beacon 92 (amber ring, pulse 1600 ms, off under reduced motion), display title, body #FCA5A5, panels (24 radius, 60 % container, 28 % border), amber progress bar, destructive-actions list with 18 dp check glyphs, status pill, white capsule "Reset Threat Score" (no icon), footnote. Dialog on this screen uses the normal themed dialog.

## Accessibility and usability
Contrast: all text pairs at least 4.5:1, edges and glyph strokes at least 3:1. Touch targets 48 dp (switch row, text actions, tabs, chips 36 + 6 padding each side). Every status is a word. Reduced motion: no scale, no spring, no beacon pulse. Font scale 200 %: frames `*-big.png` show lock, setup, dashboard, alarm banner, alarm countdown, settings, guide violations, dry-run dialog, weaken dialog and live wipe; text wraps, nothing clips, tab labels stay. RTL: not designed (app has no RTL strings today).

## Not changed (kept from code)
FLAG_SECURE on both activities; auto-relock after 30 s in background; PIN lockout (5 attempts, countdown); tab order and back targets; all dialogs' conditions; Dry-Run default ON; slider ranges; "Paranoid" preset values.

## Scope

New copy: only the Use System Colors hint. New screens: none. States that a test phone cannot enter safely were drawn from the code.
