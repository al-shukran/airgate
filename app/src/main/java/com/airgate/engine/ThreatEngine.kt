/*
 * Copyright (C) 2026 The Airgate project contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package com.airgate.engine

import android.content.Context
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.data.repository.ThreatPointCount
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.domain.model.WipeResult
import com.airgate.policy.WipeController
import java.util.UUID

/**
 * Orchestrates breach responses. Each concern is delegated to a single-responsibility
 * collaborator:
 *  - [AlarmNotifier]: critical alarm notification + full-screen/countdown activity launches
 *  - [GraceWipeScheduler]: AlarmManager scheduling/cancellation of the delayed wipe
 *  - [ReactiveHardener]: reactive hardening (airplane mode + DO restriction re-assertion)
 *  - [WipeController]: the actual (possibly dry-run) wipe execution
 */
class ThreatEngine(
    private val context: Context,
    private val repository: SecurityStateRepository,
    private val dhizukuManager: DhizukuManager,
    private val customWindowMs: Long? = null,
    private val alarmNotifier: AlarmNotifier = AlarmNotifier(context),
    internal val graceWipeScheduler: GraceWipeScheduler = GraceWipeScheduler(context)
) {
    private enum class BreachOrigin(
        val bypassEnabledGate: Boolean,
        val bypassDeviceProtectionAlarm: Boolean
    ) {
        ORDINARY(false, false),
        SELF_DEFENSE(true, true),
        STATE_TAMPER(true, true),

        /** The Keystore kept failing for several audit ticks; see [processStateTamperBreach]. */
        KEYSTORE_OUTAGE(true, true)
    }

    private val wipeController = WipeController(context, dhizukuManager)
    private val reactiveHardener = ReactiveHardener(context, repository, dhizukuManager)

    fun processBreach(event: BreachEvent) {
        processBreach(event, BreachOrigin.ORDINARY)
    }

    /**
     * The stored config a wipe decision may use, or null while the Keystore
     * cannot read it. A failure that lasts ([outage]) decides on the strict
     * fallbacks instead, but only when the device is known to be live: without
     * that the wipe could only be a simulated one.
     */
    private fun decisionConfig(outage: Boolean): AppConfig? =
        repository.readConfig() ?: if (outage) repository.getConfig().takeIf { !it.dryRunMode } else null

    /**
     * Returns false when a value the response depends on could not be read now:
     * the alarm was raised, but no point was counted, no state changed and no
     * wipe or countdown started.
     */
    private fun processBreach(event: BreachEvent, origin: BreachOrigin): Boolean {
        val outage = origin == BreachOrigin.KEYSTORE_OUTAGE
        val decisionConfig = decisionConfig(outage)
        // The alarm itself never waits: it uses the strict fallbacks.
        val config = decisionConfig ?: repository.getConfig()
        if (!config.isEnabled && !origin.bypassEnabledGate) {
            // App monitoring is disabled by the user
            return true
        }

        // Always persist the sub-cause so past alarms (and suppressed detections)
        // remain diagnosable. This runs before the suppression gate below so a
        // blocked detection is still recorded.
        repository.recordVtReason(
            event.violationType,
            event.rawMetadata["reason"]
                ?: event.rawMetadata["missing"]?.let { "Missing: $it" }
                ?: event.violationType.description
        )

        // Suppression gate: the device-protection posture alarm is OFF by default.
        // When disabled, the condition is still detected and its reason recorded, but
        // no alarm, hardening, streak, or wipe path runs — enforcement/self-healing
        // is handled independently by the posture audit. Self-defense routes pass
        // an explicit bypass because this setting controls ordinary posture alarms,
        // not the emergency response to losing the protection layer itself.
        val suppressed = when (event.violationType) {
            ViolationType.DO_RESTRICTION_MISSING ->
                !config.deviceProtectionAlarmEnabled && !origin.bypassDeviceProtectionAlarm
            // Debugging-domain events stay authorized while the owner deliberately
            // turns OFF "Block Debugging Features" for recovery/install. Firing on
            // them would re-run reactive hardening and accumulate points, so they
            // remain silent while the block is disabled.
            ViolationType.ADB_ENABLED_FLIP,
            ViolationType.DEVELOPER_OPTIONS_TOGGLE -> !config.blockDebuggingFeatures
            // USB DATA TRANSFER is a separate feature and is never authorized by the
            // debugging block. Power-only sessions (charger / power bank) never fire
            // these detectors; only a real data session (MTP/PTP/ADB/accessory/MIDI
            // function, host attach, tethering, ethernet) does, and that is always an
            // exfiltration vector regardless of the block setting.
            else -> false
        }
        if (suppressed) return true

        // Record the VT occurrence for the audit trail on every processed event.
        // The scoring-group daily point is claimed separately and only by the
        // ALARM_STREAK branch below, so benign log-only events can never spend the
        // point that drives the wipe streak.
        if (customWindowMs != null) {
            repository.recordVtBreach(event.violationType, customWindowMs)
        } else {
            repository.recordVtBreach(event.violationType)
        }

        // Decided here, on the one path both the poll and the broadcast take.
        // Null when the record cannot be read now: the alarm is raised and the point
        // waits for a later check, like a point whose score cannot be read.
        val exemption = if (event.tier == ResponseTier.ALARM_STREAK) {
            repository.isExemptAfterUpdate(event.violationType)
        } else {
            false
        }
        val exemptAfterUpdate = exemption == true
        val exemptionUnknown = exemption == null

        // The alert budget is spent only when an alert could actually launch: a
        // log-only event (or a wipe) must never use up the per-type allowance.
        // The alarm of an exempt radio has no limit: it sounds at every start.
        val canLaunchAlert = {
            exemptAfterUpdate || repository.shouldTriggerAlarmAlert(
                event.violationType,
                config.notificationsPerBreach,
                config.notificationTailMinutes
            )
        }

        when (if (exemptAfterUpdate) ResponseTier.ALARM else event.tier) {
            ResponseTier.LOG_ONLY -> {
                // Audit log only
            }
            ResponseTier.ALARM -> {
                reactiveHardener.harden()
                raiseBreachAlarm(event, canLaunchAlert)
            }
            ResponseTier.ALARM_STREAK -> {
                reactiveHardener.harden()
                // Counted and decided in one step: a pause or a PIN disarm comes
                // before it or after it, and the wipe left waiting is dropped with it.
                synchronized(wipeTransitionLock) {
                    if (!origin.bypassEnabledGate && repository.readConfig()?.isEnabled == false) return true
                    // Drops stale waiting points before this breach counts them.
                    repository.storeWaitingPoints()
                    val point = when {
                        decisionConfig == null || exemptionUnknown -> null
                        origin == BreachOrigin.ORDINARY ->
                            repository.countThreatPoint(event.violationType, customWindowMs ?: ONE_DAY_MS)
                        else -> countPoint(event.violationType)?.let {
                            // A point stored for this group makes its waiting point stale.
                            repository.forgetWaitingPoint(event.violationType.scoringGroup)
                            ThreatPointCount(it + repository.waitingPointCount(), stored = true, waiting = false)
                        }
                    }
                    val newStreak = point?.takeIf { it.stored }?.score
                    val reachedLimit = point?.score != null && point.score >= config.wipeThreshold
                    // A point that could not be stored counts toward the limit with the stored
                    // score; when together they reach it, the response starts now. A refused
                    // write that landed in this process's store, and a score that cannot be
                    // read, wait for the next audit check, never taken as below the limit.
                    if (reachedLimit && (point.stored || point.waiting)) {
                        val decided = wipeOrAlarm(event, outage, canLaunchAlert)
                        // A tamper response stays latched and an outage is counted again by the audit.
                        if (!decided && origin == BreachOrigin.ORDINARY) repository.waitingBreach = event.violationType
                        return decided
                    }
                    // The point that reaches the limit was not stored, or the score could
                    // not be read: the next audit check counts it again. A failed read is
                    // kept waiting too, never taken as below the limit; so is a point whose
                    // exemption record could not be read.
                    if (newStreak == null && origin == BreachOrigin.ORDINARY &&
                        (exemptionUnknown || (decisionConfig != null && (point?.score == null || reachedLimit)))
                    ) {
                        repository.waitingBreach = event.violationType
                    }
                    // A running countdown ends only at its deadline or a PIN-verified
                    // disarm, and an executed wipe is final: neither becomes a plain alarm.
                    val state = repository.readNow { repository.getSecurityState() }
                    if (state != null && state != SecurityState.COUNTDOWN_WIPE && state != SecurityState.WIPING) {
                        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
                    }
                    // Decided with the state, so a disarm in between does not leave
                    // an alarm without its state.
                    raiseBreachAlarm(event, canLaunchAlert)
                    return newStreak != null
                }
            }
            ResponseTier.INSTANT_WIPE -> {
                // Self-tamper / instant-wipe tier: bypass the streak accumulation entirely.
                reactiveHardener.harden()
                return wipeOrAlarm(event, outage, canLaunchAlert)
            }
        }
        return decisionConfig != null
    }

    /**
     * The streak after a breach of [type], or null when it cannot be read or the point
     * cannot be stored now. Only an ALARM_STREAK event may consume the group's
     * daily point: the first such claim in a window advances the streak, while
     * repeated claims (and claims from other tiers) leave it untouched.
     */
    private fun countPoint(type: ViolationType): Int? {
        return repository.readNow {
            if (customWindowMs != null) {
                repository.countScoringGroupPoint(type, customWindowMs)
            } else {
                repository.countScoringGroupPoint(type)
            }
        }
    }

    /** Runs the wipe path; when its decision has to wait, raises the alarm and returns false. */
    private fun wipeOrAlarm(event: BreachEvent, outage: Boolean, canLaunchAlert: () -> Boolean): Boolean {
        if (executeWipeState(outage = outage)) return true
        raiseBreachAlarm(event, canLaunchAlert)
        return false
    }

    /**
     * Routes self-defense failures (DO loss, signature tamper) through the user-selected
     * `selfTamperTier` instead of the violation type's default tier.
     */
    fun processSelfDefenseBreach(reason: String, rawMetadata: Map<String, String> = emptyMap()) {
        val violationType = ViolationType.DO_RESTRICTION_MISSING
        processBreach(
            BreachEvent(
                id = UUID.randomUUID().toString(),
                timestamp = System.currentTimeMillis(),
                violationType = violationType,
                tier = decisionConfig(outage = false)?.selfTamperTier ?: ResponseTier.ALARM,
                weight = violationType.defaultWeight,
                rawMetadata = rawMetadata + mapOf("reason" to reason)
            ),
            BreachOrigin.SELF_DEFENSE
        )
    }

    /**
     * Raises an alarm when the Device Owner authority (Dhizuku) stays unreachable.
     * An outage is not tampering, so it never adds a streak point or starts the
     * wipe, whatever `selfTamperTier` says; the wipe itself also needs that
     * authority. Like other self-defense findings it is not silenced by the
     * device-protection alarm toggle.
     */
    fun processDeviceOwnerLoss(reason: String) = processProtectionLoss(reason)

    /**
     * Raises an alarm for a protection that is gone but is not tampering (the
     * Device Owner unreachable, an access the arming needed revoked). Like
     * [processDeviceOwnerLoss], it never adds a streak point or starts the wipe.
     */
    fun processProtectionLoss(reason: String) {
        val violationType = ViolationType.DO_RESTRICTION_MISSING
        processBreach(
            BreachEvent(
                id = UUID.randomUUID().toString(),
                timestamp = System.currentTimeMillis(),
                violationType = violationType,
                tier = ResponseTier.ALARM,
                weight = violationType.defaultWeight,
                rawMetadata = mapOf("reason" to reason)
            ),
            BreachOrigin.SELF_DEFENSE
        )
    }

    /**
     * Routes a protected-state tamper through the user-selected `selfTamperTier`.
     *
     * This is the monitor defending its own persisted state, so it is processed
     * even when the watchdog is disabled: a tampered protected value can itself
     * flip `config.isEnabled` to its decrypt default (false), and gating the
     * tamper response behind the enabled flag would let the tamper silence
     * itself. The emergency response bypasses the ordinary device-protection alarm
     * toggle, and all enforcement side effects (hardening, wipe) remain the same as
     * any self-tamper at the configured tier.
     *
     * While the Keystore cannot read what the response depends on, only the
     * alarm is raised and the tamper stays latched for the next audit tick.
     * [keystoreOutage] says the failure itself lasted and is the reason.
     *
     * Returns true when the response was decided. Only then is the stored cause
     * of it answered: the latch here ends with the process.
     */
    fun processStateTamperBreach(reason: String, keystoreOutage: Boolean = false): Boolean {
        val config = decisionConfig(keystoreOutage)
        val violationType = ViolationType.DO_RESTRICTION_MISSING
        val processed = processBreach(
            BreachEvent(
                id = UUID.randomUUID().toString(),
                timestamp = System.currentTimeMillis(),
                violationType = violationType,
                tier = config?.selfTamperTier ?: ResponseTier.ALARM,
                weight = violationType.defaultWeight,
                rawMetadata = mapOf("reason" to reason)
            ),
            if (keystoreOutage) BreachOrigin.KEYSTORE_OUTAGE else BreachOrigin.STATE_TAMPER
        )
        // Without the settings the alarm was not the tier the owner chose.
        val decided = processed && config != null
        if (!decided && !keystoreOutage) repository.keepStateTamper()
        return decided
    }

    /**
     * The PIN-verified disarm. Returns false, changing nothing else, when the
     * device-protected countdown record could not be cleared (it could still
     * run the wipe after a restart), or the disarm could not be stored, in the
     * file and outside it: the countdown keeps running with its deadline, and the
     * caller tells the owner to try again. The same holds while the Keystore cannot
     * read the countdown to go back to.
     */
    fun cancelPendingWipe(): Boolean {
        synchronized(wipeTransitionLock) {
            // Taken up first, so a refused disarm goes back to it; the next audit tick then sets its alarm.
            if (resumeRecordedCountdown() ?: return false) countdownUnread.set(true)
            val previous = repository.readNow { repository.getSecurityState() } ?: return false
            val deadline = if (previous == SecurityState.COUNTDOWN_WIPE) repository.readWipeDeadline() ?: return false else 0L
            val remainingMs = if (deadline > 0L) repository.getWipeRemainingMs(deadline) else Long.MAX_VALUE
            val dropped = if (deadline > 0L) repository.lockedBootCountdownOf(deadline) else null
            // The write that ends a countdown drops its stored mode: put it back too if it is refused.
            val mode = if (previous == SecurityState.COUNTDOWN_WIPE) {
                repository.getCountdownLive() ?: repository.countdownLiveOutside() ?: dropped?.live
            } else null
            if (!repository.clearLockedBootCountdown()) {
                repository.restoreLockedBootCountdown(deadline, remainingMs, dropped)
                return false
            }
            if (!repository.setStateAndDeadline(SecurityState.ARMED_COMPLIANT, 0L)) {
                // Not stored: this process goes back to the state, the deadline and the
                // mode from before, and the countdown record to the time that was left.
                repository.setStateAndDeadline(previous, deadline, mode)
                repository.restoreLockedBootCountdown(deadline, remainingMs, dropped)
                return false
            }
            repository.setWipeRetryPending(false)
            repository.waitingBreach = null
            // Stores then drops waiting points: they must not start a fresh response after the disarm.
            repository.storeWaitingPoints()
            repository.clearWaitingPoints()
            graceWipeScheduler.cancel()
            // A retry marker that could not be removed would run the wipe again; one that
            // cannot be read now may not have been removed.
            if (repository.readNow { repository.isWipeRetryPending() } != false) return false
            // Here, so a countdown that starts right after the disarm keeps its state and banner.
            repository.clearPendingAlarm()
            return true
        }
    }

    /**
     * Runs again a wipe that the platform refused. A refused wipe (the Device
     * Owner was unreachable, for example) leaves a persisted retry marker, and
     * the periodic audit calls this once the Device Owner answers again, so a
     * decided wipe is never dropped because the authority was briefly gone. A
     * PIN-verified disarm ([cancelPendingWipe]) clears the marker. A repeated
     * refusal keeps the marker and the existing alarm without launching the
     * failure screen again.
     */
    fun retryRejectedWipe() {
        synchronized(wipeTransitionLock) {
            if (!repository.isWipeRetryPending()) return
            // While the Keystore cannot read these, the next audit tick tries again.
            val state = repository.readNow { repository.getSecurityState() } ?: return
            if (state == SecurityState.WIPING) {
                repository.setWipeRetryPending(false)
                return
            }
            val config = repository.readConfig() ?: return
            // Only a real wipe can be refused, so the retry is a real one.
            runWipe(config.copy(dryRunMode = false), lostExactAlarm = false, retry = true)
        }
    }

    /**
     * Reconciles a countdown that survived a process restart or reboot. The
     * wipe deadline is persisted on the monotonic clock when the countdown is
     * scheduled, so a reboot (which clears AlarmManager alarms) does not lose
     * the wipe:
     *  - if exact-alarm capability has been lost while the app was down (the
     *    SCHEDULE_EXACT_ALARM access was revoked and the process was killed), the
     *    wipe executes immediately — a countdown whose precise alarm can no longer
     *    be armed is a guarantee the app can no longer keep, so it fails closed,
     *  - if the deadline has not yet elapsed, the alarm is re-armed for the
     *    remaining time only (the absolute deadline never moves), and
     *  - if the deadline elapsed while the app was down, the wipe executes.
     *
     * A countdown that only its deadline outside the file still records (its write
     * was refused, or an older copy of the file was put back) runs on with that
     * deadline ([resumeRecordedCountdown]). A stored countdown with no deadline (a
     * schedule from an earlier version) starts a full grace window again, never an
     * immediate wipe: the owner can still disarm, and a restart does not leave
     * a countdown that never ends. While the Keystore cannot read the countdown
     * nothing changes, and the next audit tick runs this again
     * ([reconcileUnreadCountdown]).
     */
    fun reconcilePendingWipe() {
        synchronized(wipeTransitionLock) { reconcileCountdown(resumeRecordedCountdown()) }
    }

    /** [resumed] is the answer of [resumeRecordedCountdown], called just before. See [reconcilePendingWipe]. */
    private fun reconcileCountdown(resumed: Boolean?) {
        synchronized(wipeTransitionLock) {
            // A running countdown is a wipe already decided: pausing the watchdog
            // does not stop it. Only a PIN-verified disarm (cancelPendingWipe)
            // moves the state out of COUNTDOWN_WIPE.
            val state = repository.readNow { repository.getSecurityState() } ?: return countdownUnread.set(true)
            // Before the next step, which drops the time left recorded for a countdown not taken up yet.
            if (resumed == null && state != SecurityState.COUNTDOWN_WIPE) return countdownUnread.set(true)
            // The device-protected copy that runs the countdown before the first
            // unlock after a restart: written for a countdown from before it
            // existed, dropped when no countdown runs.
            repository.syncLockedBootCountdown()
            if (state != SecurityState.COUNTDOWN_WIPE) {
                val left = repository.readWipeDeadline() ?: return countdownUnread.set(true)
                if (left <= 0L) return
                // A deadline left without its countdown would end a later grace window early. The
                // record outside the file goes first: alone it would be resumed at the next start.
                if (repository.removeOutsideDeadline()) repository.setWipeDeadline(0L) else countdownUnread.set(true)
                return
            }
            val dropped = dropEarlierVersionPausedCountdown() ?: return countdownUnread.set(true)
            if (dropped) return
            val deadline = repository.readWipeDeadline() ?: return countdownUnread.set(true)
            if (deadline <= 0L) {
                restartCountdownWithoutDeadline()
                return
            }
            if (!graceWipeScheduler.canScheduleExactAlarms()) {
                executeWipeState(graceElapsed = true, exactAlarmLost = true)
                return
            }
            val remaining = repository.getWipeRemainingMs(deadline)
            if (remaining > 0L) {
                if (graceWipeScheduler.scheduleDelay(remaining) != GraceWipeScheduler.WipeScheduleResult.EXACT_SCHEDULED) {
                    executeWipeState(graceElapsed = true, exactAlarmLost = true)
                } else if (resumed == true) {
                    alarmNotifier.launchCountdown()
                }
            } else {
                executeWipeState(graceElapsed = true)
            }
        }
    }

    /**
     * Takes up a countdown that only its deadline outside the file still records: the
     * state goes back to the countdown, with that deadline and never a new window, in the
     * mode kept in the Keystore with that deadline. Without one, the mode of the
     * device-protected record of the same countdown counts, and the settings in force now
     * decide only when neither records it. While the failure lasts ([outage]) that
     * deadline is used also when the stored deadline cannot be read, provided its record
     * outside the file holds it. False when there is none, null when that cannot be read
     * now ([outage]: see [decisionConfig]). The caller holds [wipeTransitionLock] and sets
     * the alarm.
     */
    private fun resumeRecordedCountdown(outage: Boolean = false): Boolean? {
        val deadline = repository.readUnresumedDeadline()
            ?: if (outage) deadlineOutsideDuringOutage() else return null
        if (deadline <= 0L) return false
        val recordedLive = repository.lockedBootCountdownOf(deadline)?.live
        val live = repository.countdownLiveOutside()
            ?: recordedLive
            ?: (decisionConfig(outage) ?: return null).let { !it.dryRunMode }
        takeUpCountdown(deadline, live)
        return true
    }

    /**
     * The deadline outside the file while the stored one cannot be read: only one with a
     * device-protected record of its own counts then.
     */
    private fun deadlineOutsideDuringOutage(): Long {
        val deadline = repository.readWipeDeadline() ?: return 0L
        return if (deadline > 0L && repository.lockedBootCountdownOf(deadline) != null) deadline else 0L
    }

    /** [live] is null when the countdown's mode is not recorded; the stored one is then dropped. */
    private fun takeUpCountdown(deadline: Long, live: Boolean?) {
        repository.setStateAndDeadline(SecurityState.COUNTDOWN_WIPE, deadline, live, clearLive = live == null)
        raiseCountdownAlarm()
    }

    /**
     * Takes up a countdown that only the deadline outside the settings file still holds,
     * before the alarm receiver reads the stored state. True when one was taken up, false
     * when there is none, null when that cannot be read now.
     */
    fun takeUpRecordedCountdown(): Boolean? = synchronized(wipeTransitionLock) { resumeRecordedCountdown() }

    private fun raiseCountdownAlarm() = raisePendingAlarm(
        category = COUNTDOWN_ALARM_CATEGORY,
        description = "A wipe is scheduled. Disarm with your Armed PIN to cancel it.",
        isCountdown = true
    )

    /**
     * Called on every audit tick: runs [reconcilePendingWipe] again after the
     * countdown could not be read, starts a wipe whose decision had to wait, and
     * writes a missing device-protected record.
     */
    fun reconcileUnreadCountdown() {
        if (countdownUnread.getAndSet(false)) reconcilePendingWipe()
        decideWaitingWipe()
        repository.recordMissingLockedBootCountdown()
    }

    /** Dropped when the watchdog was paused or the streak cleared (both need the PIN) since the breach. */
    private fun decideWaitingWipe() {
        synchronized(wipeTransitionLock) {
            // Stores again every point that could not be stored; waiting points are only
            // stored here, never start a fresh response without a waiting breach.
            repository.storeWaitingPoints()
            val breach = repository.waitingBreach ?: return
            // A radio whose exemption record could not be read is scored only once it is
            // known not to be exempt; an exempt one is dropped without a point.
            when (repository.isExemptAfterUpdate(breach)) {
                true -> {
                    repository.waitingBreach = null
                    return
                }
                null -> return
                false -> Unit
            }
            val config = repository.readConfig() ?: return
            // Counts the point of a waiting breach when it was not stored; a stored one is not
            // counted twice in its window. Its repeats do not count toward the Keystore outage.
            val counted = ProtectedPrefsStore.withoutOutageCount { countPoint(breach) }
            if (counted != null) repository.forgetWaitingPoint(breach.scoringGroup)
            val stored = repository.readNow { repository.getStreak() }
            val score = if (stored != null) stored + repository.waitingPointCount()
                else counted?.plus(repository.waitingPointCount()) ?: return
            val due = config.isEnabled && score >= config.wipeThreshold
            if (due) {
                if (executeWipeState()) repository.waitingBreach = null
            } else {
                repository.waitingBreach = null
            }
        }
    }

    /** See [reconcilePendingWipe]; the caller holds [wipeTransitionLock]. */
    private fun restartCountdownWithoutDeadline() {
        val config = repository.readConfig() ?: return countdownUnread.set(true)
        val graceSeconds = config.graceWindowSeconds.takeIf { it > 0 }
            ?: AppConfig().graceWindowSeconds
        val delayMs = graceSeconds * 1000L
        repository.setStateAndDeadline(SecurityState.COUNTDOWN_WIPE, repository.getMonotonicNow() + delayMs)
        if (!graceWipeScheduler.canScheduleExactAlarms() ||
            graceWipeScheduler.scheduleDelay(delayMs) != GraceWipeScheduler.WipeScheduleResult.EXACT_SCHEDULED
        ) {
            executeWipeState(graceElapsed = true, exactAlarmLost = true)
        }
    }

    /**
     * Executes the wipe. When [exactAlarmLost] is true the wipe is a fail-closed
     * escalation: the precise grace countdown could no longer be guaranteed (the
     * SCHEDULE_EXACT_ALARM access was lost or the exact alarm could not be armed),
     * so the wipe fires immediately instead of presenting a deadline the platform
     * might never honor. That origin is recorded in the audit alarm so a fail-closed
     * wipe is never mistaken for a normal escalation.
     *
     * Returns false, changing nothing, when the Keystore cannot read what the
     * decision depends on; a countdown that is due is then tried again. When the
     * failure lasted ([outage]) an unreadable state no longer holds the response
     * back, but a recorded deadline still counts as a running countdown, in the mode
     * it started in.
     *
     * A countdown not taken up yet is taken up before any setting is read, and then
     * decided like a running one: its deadline stands, or, without a grace window or
     * exact alarms now, the wipe runs at once in the mode the countdown started in.
     *
     * While a refused wipe waits to run again, a wipe or countdown decided here is a
     * real one, whatever Dry-Run says now ([runsLive]).
     */
    fun executeWipeState(
        graceElapsed: Boolean = false,
        exactAlarmLost: Boolean = false,
        outage: Boolean = false
    ): Boolean {
        synchronized(wipeTransitionLock) {
            var elapsed = graceElapsed
            var state = repository.readNow { repository.getSecurityState() }
            if (state == null && !outage) return waitForCountdown(graceElapsed)
            // A countdown whose deadline passed during the failure does not wait for its end.
            if (outage && (state == null || (state == SecurityState.COUNTDOWN_WIPE && !graceElapsed))) {
                // An unreadable deadline is no missing one: a countdown known here keeps its own.
                val deadline = repository.readWipeDeadline() ?: repository.lastWipeDeadline()
                if (deadline > 0L && repository.getWipeRemainingMs(deadline) > 0L) return true
                elapsed = deadline > 0L
                // One the file cannot be shown to hold is taken up before its mode is read: the
                // device-protected record of this deadline is its mode, or without one it has none.
                if (elapsed && state == null && repository.isCountdownOnlyOutside() != false) {
                    takeUpCountdown(
                        deadline,
                        repository.countdownLiveOutside() ?: repository.lockedBootCountdownOf(deadline)?.live
                    )
                }
                state = if (elapsed) SecurityState.COUNTDOWN_WIPE else state ?: SecurityState.ALARM_ACTIVE
            }
            // A wipe that already executed is final: a later breach or audit tick
            // must not start another countdown or run the wipe again.
            if (state == SecurityState.WIPING) return true
            var resumed: Boolean? = false
            if (state != SecurityState.COUNTDOWN_WIPE && !elapsed) {
                resumed = resumeRecordedCountdown(outage)
                if (resumed == null && !outage) return waitForCountdown(graceElapsed)
                if (resumed == true) {
                    state = SecurityState.COUNTDOWN_WIPE
                    // As above: while the failure lasts, the deadline stands whatever the settings say.
                    if (outage) {
                        reconcileCountdown(resumed)
                        return true
                    }
                }
            }
            val config = decisionConfig(outage) ?: return waitForCountdown(elapsed)
            val countdownWanted = !elapsed && config.graceWindowSeconds > 0
            if (countdownWanted && graceWipeScheduler.canScheduleExactAlarms()) {
                // The wipe countdown is latched: once it is running, a further breach
                // must not re-arm it. The absolute wipe deadline stands, so repeated
                // breaches cannot postpone the wipe indefinitely. Only the deadline
                // reaching or the owner disarming moves the state.
                if (state == SecurityState.COUNTDOWN_WIPE) {
                    // One taken up just now still needs its alarm.
                    if (resumed == true) reconcileCountdown(resumed)
                    return true
                }
                // The countdown runs in the mode in force now, or as a real one while a
                // refused wipe waits to run again: a later settings change or reset to
                // defaults does not turn it into a simulation.
                val live = runsLive(!config.dryRunMode) ?: return waitForCountdown(graceElapsed)
                // A refused write still holds in this process and is tried again at
                // every audit tick (storeUnstored); after a restart the countdown is
                // taken up from its deadline outside the file (reconcilePendingWipe).
                repository.setStateAndDeadline(
                    SecurityState.COUNTDOWN_WIPE,
                    repository.getMonotonicNow() + config.graceWindowSeconds * 1000L,
                    live = live
                )
                if (graceWipeScheduler.schedule(config) != GraceWipeScheduler.WipeScheduleResult.EXACT_SCHEDULED) {
                    // The precise alarm could not be armed after all: a countdown
                    // the platform may never fire on time is a lie. Fail closed to
                    // the wipe instead of running an unguaranteed deadline.
                    return executeWipeState(graceElapsed = true, exactAlarmLost = true, outage = outage)
                }
                raiseCountdownAlarm()
                alarmNotifier.launchCountdown()
            } else {
                // A precise countdown is not wanted (no grace window, or this is the
                // grace-expired path) or cannot be armed (exact-alarm capability
                // missing): execute the wipe. When a countdown was wanted but the
                // exact alarm could not be armed, the wipe is a fail-closed escalation
                // and is recorded as such in the audit alarm.
                val lostExactAlarm = exactAlarmLost ||
                    (countdownWanted && !graceWipeScheduler.canScheduleExactAlarms())
                val countdown = state == SecurityState.COUNTDOWN_WIPE
                if (elapsed && !countdown) return true
                if (countdown && elapsed) {
                    val dropped = dropEarlierVersionPausedCountdown()
                        ?: if (outage) false else return waitForCountdown(graceElapsed)
                    if (dropped) return true
                }
                val decidedLive = if (countdown) {
                    val mode = { startedLive() ?: !config.dryRunMode }
                    // A stored mode that stays unreadable counts as none.
                    if (outage) mode() else repository.readNow(mode) ?: return waitForCountdown(graceElapsed)
                } else {
                    !config.dryRunMode
                }
                val live = runsLive(decidedLive) ?: return waitForCountdown(elapsed)
                runWipe(config.copy(dryRunMode = !live), lostExactAlarm, retry = false)
            }
            return true
        }
    }

    /**
     * Whether the running countdown started as a real one: the mode kept in the Keystore with the
     * deadline outside the file, else the stored mode. Without either, the mode of its
     * device-protected record counts when the Keystore failed on the stored mode or the file recorded
     * none for this countdown; a stored mode that was written and is now damaged or deleted counts as
     * no mode and is not replaced by the record. Null when none holds it.
     */
    private fun startedLive(): Boolean? {
        // The mode kept with the deadline outside the file is the one the countdown started in.
        repository.countdownLiveOutside()?.let { return it }
        var stored: Boolean? = null
        // A failed read is no value: the record of this countdown decides.
        repository.readNow { stored = repository.getCountdownLive() } ?: return recordedLive()
        if (stored != null) return stored
        if (repository.isCountdownLiveRecorded()) return null
        return recordedLive()
    }

    /** The mode in the device-protected record of the running countdown, or null when it holds none. */
    private fun recordedLive(): Boolean? =
        repository.lockedBootCountdownOf(repository.readWipeDeadline() ?: repository.lastWipeDeadline())?.live

    /**
     * Whether a wipe decided as [live] runs as a real one: also while a refused wipe, always a real one,
     * waits to run again ([retryRejectedWipe]). Null when that cannot be read now.
     */
    private fun runsLive(live: Boolean): Boolean? = if (live) true else repository.readNow { repository.isWipeRetryPending() }

    /** A countdown that is due ([graceElapsed]) but cannot be read is tried again on the next audit tick. */
    private fun waitForCountdown(graceElapsed: Boolean): Boolean {
        if (graceElapsed) countdownUnread.set(true)
        return false
    }

    /**
     * Earlier versions skipped a countdown while the watchdog was paused and left
     * it stored. Such a countdown (no recorded mode, watchdog paused) is
     * cancelled with an alarm instead of wiping the device after an update.
     * Returns true when it was cancelled, or is at the next audit tick because its
     * record outside the file could not be removed; null when it cannot be read now.
     */
    private fun dropEarlierVersionPausedCountdown(): Boolean? {
        // A damaged or deleted stored mode was recorded and counts as a running countdown, not as one
        // of an earlier version with no mode.
        val drop = repository.readNow {
            startedLive() == null && !repository.isCountdownLiveRecorded() && !repository.getConfig().isEnabled
        }
        if (drop != true) return drop
        // That record goes first: alone it would be resumed at the next start.
        if (!repository.removeOutsideDeadline()) {
            countdownUnread.set(true)
            return true
        }
        repository.setStateAndDeadline(SecurityState.ALARM_ACTIVE, 0L)
        graceWipeScheduler.cancel()
        raisePendingAlarm(
            category = COUNTDOWN_CANCELLED_CATEGORY,
            description = "A wipe countdown left from before the update, paused at the time, was cancelled. No data was erased."
        )
        return true
    }

    /**
     * Executes the wipe and records its outcome, which also ends the countdown: the
     * scheduled wipe is no longer pending once it fired or was refused. The caller
     * holds [wipeTransitionLock].
     */
    private fun runWipe(config: AppConfig, lostExactAlarm: Boolean, retry: Boolean) {
        when (val result = wipeController.executeWipe(config)) {
            WipeResult.ACCEPTED, WipeResult.SIMULATED -> {
                // Before the state change: the wipe screen reads it once WIPING shows.
                repository.setWipeRanLive(result == WipeResult.ACCEPTED)
                repository.setStateAndDeadline(SecurityState.WIPING, 0L)
                repository.setWipeRetryPending(false)
                if (lostExactAlarm) {
                    raisePendingAlarm(
                        category = WIPE_EXECUTED_EXACT_LOST_CATEGORY,
                        description = "The wipe executed early because the precise countdown could no longer be guaranteed (exact-alarm access lost)."
                    )
                } else {
                    raisePendingAlarm(
                        category = WIPE_ALARM_CATEGORY,
                        description = if (result == WipeResult.SIMULATED) {
                            "A simulated wipe ran. No data was erased."
                        } else {
                            "The system accepted the factory reset. This device is being erased."
                        }
                    )
                }
            }
            WipeResult.REJECTED -> {
                // The platform refused the wipe: the device's data is still present,
                // so it must never be shown as wiped. Return to the alarm state and
                // surface the failure loudly instead of silently claiming success.
                repository.setStateAndDeadline(SecurityState.ALARM_ACTIVE, 0L)
                // Keep the decision: the audit runs the wipe again once the
                // Device Owner answers (see retryRejectedWipe).
                repository.setWipeRetryPending(true)
                if (retry) return
                if (lostExactAlarm) {
                    raisePendingAlarm(
                        category = WIPE_FAILED_EXACT_LOST_CATEGORY,
                        description = "The wipe was rejected by the system; device data has not been erased. The precise countdown could no longer be guaranteed (exact-alarm access lost)."
                    )
                } else {
                    raisePendingAlarm(
                        category = WIPE_FAILED_ALARM_CATEGORY,
                        description = "The wipe was rejected by the system; device data has not been erased."
                    )
                }
                alarmNotifier.launchWipeFailure()
            }
        }
    }

    /** A breach after an executed wipe keeps the wipe's alarm record and opens no alarm. */
    private fun raiseBreachAlarm(event: BreachEvent, canLaunchAlert: () -> Boolean) {
        if (repository.getSecurityState() == SecurityState.WIPING) return
        raisePendingAlarm(event.violationType.scoringGroup.displayName, event.violationType.description)
        if (canLaunchAlert()) {
            alarmNotifier.launch(event)
        }
    }

    /**
     * Records the in-app alarm marker so the alarm is never entirely invisible:
     * persisted independently of the notification / activity surfaces, it is what
     * the dashboard surfaces to an owner who must acknowledge it with the Armed
     * PIN. It is informational — it never gates the wipe, which fires on schedule.
     */
    private fun raisePendingAlarm(category: String, description: String, isCountdown: Boolean = false) {
        // A plain alarm must not replace a running countdown's marker: the dashboard would
        // drop the wipe warning, and its PIN path would acknowledge without cancelling the wipe.
        // A state that cannot be read now is a countdown when a deadline is, or may be, recorded.
        val countdownRuns = repository.readNow { repository.getSecurityState() == SecurityState.COUNTDOWN_WIPE }
            ?: (repository.readWipeDeadline() != 0L)
        if (!isCountdown && countdownRuns) return
        repository.setPendingAlarm(
            PendingAlarm(
                category = category,
                description = description,
                timestamp = System.currentTimeMillis(),
                isCountdown = isCountdown
            )
        )
    }

    companion object {
        private val wipeTransitionLock = SecurityStateRepository.wipeTransitionLock
        private const val ONE_DAY_MS = 24 * 60 * 60 * 1000L

        /** A countdown could not be read when it was due or reconciled; the next audit tick tries again. */
        internal val countdownUnread = java.util.concurrent.atomic.AtomicBoolean(false)

        const val COUNTDOWN_ALARM_CATEGORY = "WIPE COUNTDOWN"
        const val COUNTDOWN_CANCELLED_CATEGORY = "WIPE COUNTDOWN CANCELLED"
        const val CANCEL_NOT_SAVED_MESSAGE =
            "The wipe was not cancelled: the disarm could not be saved. Enter your Armed PIN again."
        const val WIPE_ALARM_CATEGORY = "WIPE EXECUTED"
        const val WIPE_FAILED_ALARM_CATEGORY = "WIPE FAILED"
        const val WIPE_EXECUTED_EXACT_LOST_CATEGORY = "WIPE EXECUTED — EXACT ALARM LOST"
        const val WIPE_FAILED_EXACT_LOST_CATEGORY = "WIPE FAILED — EXACT ALARM LOST"
    }
}
