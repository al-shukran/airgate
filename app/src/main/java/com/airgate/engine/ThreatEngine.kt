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
import com.airgate.data.repository.SecurityStateRepository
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
        STATE_TAMPER(true, true)
    }

    private val wipeController = WipeController(context, dhizukuManager)
    private val reactiveHardener = ReactiveHardener(context, repository, dhizukuManager)

    fun processBreach(event: BreachEvent) {
        processBreach(event, BreachOrigin.ORDINARY)
    }

    private fun processBreach(event: BreachEvent, origin: BreachOrigin) {
        val config = repository.getConfig()
        if (!config.isEnabled && !origin.bypassEnabledGate) {
            // App monitoring is disabled by the user
            return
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
        if (suppressed) return

        // Record the VT occurrence for the audit trail on every processed event.
        // The scoring-group daily point is claimed separately and only by the
        // ALARM_STREAK branch below, so benign log-only events can never spend the
        // point that drives the wipe streak.
        if (customWindowMs != null) {
            repository.recordVtBreach(event.violationType, customWindowMs)
        } else {
            repository.recordVtBreach(event.violationType)
        }

        // The alert budget is spent only when an alert could actually launch: a
        // log-only event (or a wipe) must never use up the per-type allowance.
        val canLaunchAlert = {
            repository.shouldTriggerAlarmAlert(
                event.violationType,
                config.notificationsPerBreach,
                config.notificationTailMinutes
            )
        }

        when (event.tier) {
            ResponseTier.LOG_ONLY -> {
                // Audit log only
            }
            ResponseTier.ALARM -> {
                reactiveHardener.harden()
                raiseBreachAlarm(event, canLaunchAlert)
            }
            ResponseTier.ALARM_STREAK -> {
                reactiveHardener.harden()
                // Only an ALARM_STREAK event may consume the group's daily point:
                // the first such claim in a window advances the streak, while
                // repeated claims (and claims from other tiers) leave it untouched.
                val pointClaimed = if (customWindowMs != null) {
                    repository.claimScoringGroupPoint(event.violationType, customWindowMs)
                } else {
                    repository.claimScoringGroupPoint(event.violationType)
                }
                val newStreak = if (pointClaimed) {
                    repository.incrementStreak(1)
                } else {
                    repository.getStreak()
                }

                if (newStreak >= config.wipeThreshold) {
                    executeWipeState()
                } else {
                    // A running countdown ends only at its deadline or a PIN-verified
                    // disarm, and an executed wipe is final: neither becomes a plain alarm.
                    synchronized(wipeTransitionLock) {
                        val state = repository.getSecurityState()
                        if (state != SecurityState.COUNTDOWN_WIPE && state != SecurityState.WIPING) {
                            repository.setSecurityState(SecurityState.ALARM_ACTIVE)
                        }
                        // Decided with the state, so a disarm in between does not leave
                        // an alarm without its state.
                        raiseBreachAlarm(event, canLaunchAlert)
                    }
                }
            }
            ResponseTier.INSTANT_WIPE -> {
                // Self-tamper / instant-wipe tier: bypass the streak accumulation entirely.
                reactiveHardener.harden()
                executeWipeState()
            }
        }
    }

    /**
     * Routes self-defense failures (DO loss, signature tamper) through the user-selected
     * `selfTamperTier` instead of the violation type's default tier.
     */
    fun processSelfDefenseBreach(reason: String, rawMetadata: Map<String, String> = emptyMap()) {
        val config = repository.getConfig()
        val violationType = ViolationType.DO_RESTRICTION_MISSING
        processBreach(
            BreachEvent(
                id = UUID.randomUUID().toString(),
                timestamp = System.currentTimeMillis(),
                violationType = violationType,
                tier = config.selfTamperTier,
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
     */
    fun processStateTamperBreach(reason: String) {
        val config = repository.getConfig()
        val violationType = ViolationType.DO_RESTRICTION_MISSING
        processBreach(
            BreachEvent(
                id = UUID.randomUUID().toString(),
                timestamp = System.currentTimeMillis(),
                violationType = violationType,
                tier = config.selfTamperTier,
                weight = violationType.defaultWeight,
                rawMetadata = mapOf("reason" to reason)
            ),
            BreachOrigin.STATE_TAMPER
        )
    }

    /**
     * The PIN-verified disarm. Returns false, changing nothing else, when the
     * device-protected countdown record could not be cleared (it could still
     * run the wipe after a restart) or the disarmed state could not be stored:
     * the countdown keeps running with its deadline, and the caller tells the
     * owner to try again.
     */
    fun cancelPendingWipe(): Boolean {
        synchronized(wipeTransitionLock) {
            val previous = repository.getSecurityState()
            // 0 can also mean an unreadable deadline: never recorded as time left.
            val remainingMs = repository.getWipeRemainingMs().takeIf { it > 0L } ?: Long.MAX_VALUE
            if (!repository.clearLockedBootCountdown()) {
                repository.syncLockedBootCountdown(atMostMs = remainingMs)
                return false
            }
            if (!repository.setSecurityState(SecurityState.ARMED_COMPLIANT)) {
                // Not stored: this process goes back to the stored state too, and
                // the countdown record to the time that was left.
                repository.setSecurityState(previous)
                repository.syncLockedBootCountdown(atMostMs = remainingMs)
                return false
            }
            repository.setWipeDeadline(0L)
            repository.setWipeRetryPending(false)
            graceWipeScheduler.cancel()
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
            if (repository.getSecurityState() == SecurityState.WIPING) {
                repository.setWipeRetryPending(false)
                return
            }
            // Only a real wipe can be refused, so the retry is a real one.
            runWipe(repository.getConfig().copy(dryRunMode = false), lostExactAlarm = false, retry = true)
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
     * A countdown with no readable deadline (its write failed, or a schedule
     * from an earlier version) starts a full grace window again, never an
     * immediate wipe: the owner can still disarm, and a restart does not leave
     * a countdown that never ends.
     */
    fun reconcilePendingWipe() {
        synchronized(wipeTransitionLock) {
            // The device-protected copy that runs the countdown before the first
            // unlock after a restart: written for a countdown from before it
            // existed, dropped when no countdown runs.
            repository.syncLockedBootCountdown()
            // A running countdown is a wipe already decided: pausing the watchdog
            // does not stop it. Only a PIN-verified disarm (cancelPendingWipe)
            // moves the state out of COUNTDOWN_WIPE.
            if (repository.getSecurityState() != SecurityState.COUNTDOWN_WIPE) return
            if (dropEarlierVersionPausedCountdown()) return
            val deadline = repository.getWipeDeadline()
            if (deadline <= 0L) {
                restartCountdownWithoutDeadline()
                return
            }
            if (!graceWipeScheduler.canScheduleExactAlarms()) {
                executeWipeState(graceElapsed = true, exactAlarmLost = true)
                return
            }
            val remaining = repository.getWipeRemainingMs()
            if (remaining > 0L) {
                if (graceWipeScheduler.scheduleDelay(remaining) != GraceWipeScheduler.WipeScheduleResult.EXACT_SCHEDULED) {
                    executeWipeState(graceElapsed = true, exactAlarmLost = true)
                }
            } else {
                executeWipeState(graceElapsed = true)
            }
        }
    }

    /** See [reconcilePendingWipe]; the caller holds [wipeTransitionLock]. */
    private fun restartCountdownWithoutDeadline() {
        val graceSeconds = repository.getConfig().graceWindowSeconds.takeIf { it > 0 }
            ?: AppConfig().graceWindowSeconds
        val delayMs = graceSeconds * 1000L
        repository.setWipeDeadline(repository.getMonotonicNow() + delayMs)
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
     */
    fun executeWipeState(graceElapsed: Boolean = false, exactAlarmLost: Boolean = false) {
        synchronized(wipeTransitionLock) {
            // A wipe that already executed is final: a later breach or audit tick
            // must not start another countdown or run the wipe again.
            if (repository.getSecurityState() == SecurityState.WIPING) return
            val config = repository.getConfig()
            val countdownWanted = !graceElapsed && config.graceWindowSeconds > 0
            if (countdownWanted && graceWipeScheduler.canScheduleExactAlarms()) {
                // The wipe countdown is latched: once it is running, a further breach
                // must not re-arm it. The absolute wipe deadline stands, so repeated
                // breaches cannot postpone the wipe indefinitely. Only the deadline
                // reaching or the owner disarming moves the state.
                if (repository.getSecurityState() == SecurityState.COUNTDOWN_WIPE) return
                // The countdown runs in the mode in force now: a later settings
                // change or reset to defaults does not turn it into a simulation.
                repository.setCountdownLive(!config.dryRunMode)
                // The deadline is stored before the state, so a stored countdown
                // has its deadline. If that write fails, the alarm below still
                // fires in this process, and after a restart the countdown
                // starts a full grace window again (reconcilePendingWipe).
                repository.setWipeDeadline(
                    repository.getMonotonicNow() + config.graceWindowSeconds * 1000L
                )
                repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)
                if (graceWipeScheduler.schedule(config) != GraceWipeScheduler.WipeScheduleResult.EXACT_SCHEDULED) {
                    // The precise alarm could not be armed after all: a countdown
                    // the platform may never fire on time is a lie. Fail closed to
                    // the wipe instead of running an unguaranteed deadline.
                    executeWipeState(graceElapsed = true, exactAlarmLost = true)
                    return
                }
                raisePendingAlarm(
                    category = COUNTDOWN_ALARM_CATEGORY,
                    description = "A wipe is scheduled. Disarm with your Armed PIN to cancel it.",
                    isCountdown = true
                )
                alarmNotifier.launchCountdown()
            } else {
                // A precise countdown is not wanted (no grace window, or this is the
                // grace-expired path) or cannot be armed (exact-alarm capability
                // missing): execute the wipe. When a countdown was wanted but the
                // exact alarm could not be armed, the wipe is a fail-closed escalation
                // and is recorded as such in the audit alarm.
                val lostExactAlarm = exactAlarmLost ||
                    (countdownWanted && !graceWipeScheduler.canScheduleExactAlarms())
                if (graceElapsed && repository.getSecurityState() != SecurityState.COUNTDOWN_WIPE) return
                val countdown = repository.getSecurityState() == SecurityState.COUNTDOWN_WIPE
                if (countdown && graceElapsed && dropEarlierVersionPausedCountdown()) return
                val decidedLive = if (countdown) repository.getCountdownLive() else null
                val effective = decidedLive?.let { config.copy(dryRunMode = !it) } ?: config
                runWipe(effective, lostExactAlarm, retry = false)
            }
        }
    }

    /**
     * Earlier versions skipped a countdown while the watchdog was paused and left
     * it stored. Such a countdown (no recorded mode, watchdog paused) is
     * cancelled with an alarm instead of wiping the device after an update.
     * Returns true when it was cancelled.
     */
    private fun dropEarlierVersionPausedCountdown(): Boolean {
        if (repository.getCountdownLive() != null || repository.getConfig().isEnabled) return false
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        repository.setWipeDeadline(0L)
        graceWipeScheduler.cancel()
        raisePendingAlarm(
            category = COUNTDOWN_CANCELLED_CATEGORY,
            description = "A wipe countdown left from before the update, paused at the time, was cancelled. No data was erased."
        )
        return true
    }

    /** Executes the wipe and records its outcome; the caller holds [wipeTransitionLock]. */
    private fun runWipe(config: AppConfig, lostExactAlarm: Boolean, retry: Boolean) {
        when (val result = wipeController.executeWipe(config)) {
            WipeResult.ACCEPTED, WipeResult.SIMULATED -> {
                // Before the state change: the wipe screen reads it once WIPING shows.
                repository.setWipeRanLive(result == WipeResult.ACCEPTED)
                repository.setSecurityState(SecurityState.WIPING)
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
                repository.setSecurityState(SecurityState.ALARM_ACTIVE)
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
        // The scheduled wipe is no longer pending once it fired (or was refused).
        repository.setWipeDeadline(0L)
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
        if (!isCountdown && repository.getSecurityState() == SecurityState.COUNTDOWN_WIPE) return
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
