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

package com.airgate.service

import android.content.Context
import android.util.Log
import com.airgate.BuildConfig
import com.airgate.data.repository.HeartbeatRead
import com.airgate.data.repository.HeartbeatStore
import com.airgate.data.repository.HeartbeatVerdict
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.data.repository.StoredPin
import com.airgate.defense.SelfDefenseManager
import com.airgate.detector.SignalListener
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.ViolationType
import com.airgate.domain.model.BreachEvent
import com.airgate.engine.ThreatEngine
import com.airgate.policy.DevicePolicyEnforcer
import java.util.UUID

class PostureAudit(
    private val context: Context,
    private val repository: SecurityStateRepository = SecurityStateRepository(context),
    private val dhizukuManager: DhizukuManager = DhizukuManager(context),
    private val threatEngine: ThreatEngine = ThreatEngine(context, repository, dhizukuManager),
    private val policyEnforcer: DevicePolicyEnforcer = DevicePolicyEnforcer(context, dhizukuManager),
    expectedSignatureHash: String? = BuildConfig.EXPECTED_SIGNATURE_HASH,
    internal val selfDefenseManager: SelfDefenseManager = SelfDefenseManager(
        context, dhizukuManager, threatEngine, expectedSignatureHash, repository
    )
) : SignalListener {

    /**
     * Consumes and escalates any latched protected-state tamper without running
     * the rest of the audit (policy re-assertion, restriction audit, self-defense
     * signature check). This is the always-on tamper leg: the watchdog's periodic
     * loop calls it whether or not the watchdog is enabled, so a paused monitor
     * still detects tampering with its own persisted state — the tamper circuits
     * stay awake while the intrusion zones sleep. Returns true when a tamper was
     * processed.
     *
     * In addition to the latched store flag (config / security-state / streak
     * blobs), the leg actively verifies the Armed PIN credential: a configured
     * but unreadable PIN is tampering with the monitor's own credential state
     * and must escalate exactly like any other protected-state tamper, never be
     * left as a silent brick.
     */
    fun checkTamperOnly(): Boolean {
        val stateTampered = processPendingStateTamper()
        val heartbeatTampered = checkHeartbeat()
        val pinTampered = checkPinCredentialTamper()
        repository.storeUnstored()
        retryRejectedWipe()
        threatEngine.reconcileUnreadCountdown()
        checkAlarmAccess()
        // Last, so a Keystore failure met anywhere in this tick counts for this tick.
        val keystoreOutage = processKeystoreOutage()
        return stateTampered || heartbeatTampered || pinTampered || keystoreOutage
    }

    /**
     * Watches the watchdog's own liveness. Every audit check stores a heartbeat on
     * the awake-time clock, with a generation, the boot identity and whether the
     * periodic alarm audit recorded it. When the next check finds an unexplained
     * gap longer than [HeartbeatStore.GAP_THRESHOLD_MS] while armed (the watchdog
     * was force stopped, or did not run), or a start after a reboot with no boot
     * marker (a force stop suppressed the boot broadcast), or a stored heartbeat
     * that was changed or deleted, it starts the normal self-tamper response. A
     * normal process restart or crash restarts inside the threshold; a normal
     * reboot is explained by the boot marker the boot receiver writes in
     * device-protected storage; deep sleep writes no heartbeat and is not counted.
     * An alarm audit tick records the heartbeat without starting a response from
     * a gap, because the service may be down between alarm ticks; the next
     * service check allows up to the alarm cadence plus the threshold after an
     * alarm heartbeat. A cleared or reinstalled install has no heartbeat; when
     * the Device Owner still reports Airgate's uninstall block or its
     * user-control-disabled entry, a protected install was cleared and the
     * response starts. While paused the heartbeat keeps running and a gap starts
     * no response. A refused heartbeat write is kept in memory and retried at
     * every check; a gap or missing-marker verdict whose confirming write is
     * refused is kept and retried instead, so the response starts once the
     * storage accepts the write, while the stale stored copy is not taken for a
     * gap. Returns true when a heartbeat tamper was detected.
     */
    private fun checkHeartbeat(recordOnly: Boolean = false): Boolean {
        val config = repository.readConfig() ?: return false
        repository.refusedHeartbeatVerdict()?.let { refused ->
            if (!recordHeartbeat(refused.previousGeneration, recordOnly, refused)) return false
            return handleHeartbeatTamper(
                reason = verdictReason(refused),
                previousGeneration = refused.previousGeneration,
                recordOnly = recordOnly,
                storedBefore = true
            )
        }
        val now = repository.getUptimeMillis()
        return when (val read = repository.readHeartbeat()) {
            HeartbeatRead.Unavailable -> false
            HeartbeatRead.Lost -> {
                // The key-loss response covers the lost heartbeat; start the next one with the new key.
                recordHeartbeat(null, recordOnly)
                false
            }
            HeartbeatRead.Tampered -> handleHeartbeatTamper(
                reason = "The watchdog heartbeat record was changed or deleted (tamper)",
                previousGeneration = null,
                recordOnly = recordOnly,
                storedBefore = false
            )
            HeartbeatRead.Absent -> {
                if (!repository.isPinSet() && policyEnforcer.verifySelfProtection().values.any { it }) {
                    handleHeartbeatTamper(
                        reason = "The watchdog storage was cleared or Airgate reinstalled while it was protected (tamper)",
                        previousGeneration = null,
                        recordOnly = recordOnly,
                        storedBefore = false
                    )
                } else {
                    recordHeartbeat(null, recordOnly)
                    false
                }
            }
            is HeartbeatRead.Present -> checkPresentHeartbeat(read.heartbeat, config, now, recordOnly)
        }
    }

    private fun checkPresentHeartbeat(
        last: com.airgate.data.repository.Heartbeat,
        config: com.airgate.domain.model.AppConfig,
        now: Long,
        recordOnly: Boolean
    ): Boolean {
        val currentId = repository.currentBootId()
        val currentCount = repository.currentBootCount()
        val identityChanged: Boolean? = when {
            last.bootId != null && currentId != null -> last.bootId != currentId
            last.bootCount != null && currentCount != null -> last.bootCount != currentCount
            else -> null
        }
        val rebooted = identityChanged ?: (now < last.timestamp)
        if (rebooted) {
            // Without a boot marker store wired (a direct repository construction),
            // a missing marker is unknown, not a force stop.
            if (config.isEnabled && repository.hasBootMarker() && !repository.bootMarkerMatchesCurrentBoot()) {
                // A refused heartbeat write leaves the old stored copy behind; do not
                // take that for a force stop. Only a stored new heartbeat confirms it.
                val verdict = HeartbeatVerdict.MissingBootMarker(last.generation)
                if (!recordHeartbeat(last.generation, recordOnly, verdict)) return false
                return handleHeartbeatTamper(
                    reason = verdictReason(verdict),
                    previousGeneration = last.generation,
                    recordOnly = recordOnly,
                    storedBefore = true
                )
            }
            recordHeartbeat(last.generation, recordOnly)
            return false
        }
        val allowanceMs = if (last.fromAlarm) {
            maxOf(
                HeartbeatStore.GAP_THRESHOLD_MS,
                config.safetyNetIntervalMinutes * 60_000L + HeartbeatStore.GAP_THRESHOLD_MS
            )
        } else {
            HeartbeatStore.GAP_THRESHOLD_MS
        }
        if (now - last.timestamp > allowanceMs) {
            if (config.isEnabled && !recordOnly) {
                // Store the new heartbeat first: if the storage refuses it now, the
                // old stored copy is stale because of the refusal, not because the
                // watchdog stopped, so no response starts from it.
                val minutes = (allowanceMs + 59_999L) / 60_000L
                val verdict = HeartbeatVerdict.Gap(last.generation, minutes)
                if (!recordHeartbeat(last.generation, false, verdict)) return false
                return handleHeartbeatTamper(
                    reason = verdictReason(verdict),
                    previousGeneration = last.generation,
                    recordOnly = recordOnly,
                    storedBefore = true
                )
            }
            recordHeartbeat(last.generation, recordOnly)
            return false
        }
        recordHeartbeat(last.generation, recordOnly)
        return false
    }

    /** The self-tamper reason for a gap or missing-marker verdict. */
    private fun verdictReason(verdict: HeartbeatVerdict): String = when (verdict) {
        is HeartbeatVerdict.Gap ->
            "The watchdog heartbeat stopped for more than ${verdict.minutes} minutes while the phone was awake (tamper)"
        is HeartbeatVerdict.MissingBootMarker ->
            "The watchdog heartbeat did not run after the phone restarted: a force stop hid it before the restart (tamper)"
    }

    /** Stores the heartbeat first and drops the boot marker only once it is stored. */
    private fun recordHeartbeat(
        previousGeneration: Long?,
        recordOnly: Boolean,
        verdict: HeartbeatVerdict? = null
    ): Boolean {
        val stored = repository.recordHeartbeat(previousGeneration, recordOnly, verdict) != null
        if (stored) repository.consumeBootMarker()
        return stored
    }

    private fun handleHeartbeatTamper(
        reason: String,
        previousGeneration: Long?,
        recordOnly: Boolean,
        storedBefore: Boolean
    ): Boolean {
        // A heartbeat read that latched a tamper is answered here; clear any stale flag so it runs once.
        repository.consumeStateTamperFlag()
        val decided = threatEngine.processStateTamperBreach(reason = reason)
        if (decided) {
            repository.answerTamper()
            if (!storedBefore) recordHeartbeat(previousGeneration, recordOnly)
        }
        return true
    }

    fun executeCheck(): Boolean {
        val config = repository.getConfig()

        // 0. If any protected setting failed to verify/decrypt since the last
        //    check, treat it as tampering with persisted state before trusting
        //    anything else. This runs ahead of the enabled gate on purpose: a
        //    tampered value can itself flip config.isEnabled to its decrypt
        //    default (false), so gating the tamper response behind the enabled
        //    flag would let the tamper silence itself. The response still
        //    respects the device-protection alarm toggle downstream.
        processPendingStateTamper()
        retryRejectedWipe()

        if (!config.isEnabled) {
            // A pause whose disarm could not read the settings tries again here,
            // on the audit alarm that is still scheduled for it.
            runCatching { WatchdogDisarm.retryIfPending(context) }
            return false
        }

        // The periodic alarm audit is the backstop that keeps running when the
        // service is down, so it records the heartbeat too, marked as an alarm tick.
        checkHeartbeat(recordOnly = true)

        // 1. Re-assert all policies FIRST so a transient gap (e.g. a Dhizuku binder
        //    flake at boot/wake) is repaired before anything is audited. Verifying
        //    before enforcing would raise a false "Device Protection Bypassed" on
        //    every such blip, which is the wake-up false alarm this ordering addresses.
        //    Airplane mode is enforced separately to avoid coupling it to the
        //    debugging toggle.
        policyEnforcer.enforceAirplaneMode(config)
        policyEnforcer.enforceAllPolicies(config)

        // 2. Audit active user restrictions and Airgate's own uninstall and
        //    force-stop blocks: a block the Device Owner refused is reported, not ignored.
        val activeRestrictions = policyEnforcer.verifyActiveRestrictions(config) +
            policyEnforcer.verifySelfProtection()
        val missingRestrictions = activeRestrictions.filterValues { !it }
        if (missingRestrictions.isNotEmpty()) {
            onBreachDetected(
                BreachEvent(
                    id = UUID.randomUUID().toString(),
                    timestamp = System.currentTimeMillis(),
                    violationType = ViolationType.DO_RESTRICTION_MISSING,
                    tier = ViolationType.DO_RESTRICTION_MISSING.defaultTier,
                    weight = ViolationType.DO_RESTRICTION_MISSING.defaultWeight,
                    rawMetadata = mapOf("missing" to missingRestrictions.keys.joinToString(","))
                )
            )
        }

        // 3. Perform Self-Defense audit (DO status & signature check)
        selfDefenseManager.performSelfDefenseAudit()

        return true
    }

    override fun onBreachDetected(event: BreachEvent) {
        threatEngine.processBreach(event)
    }

    /**
     * Runs a refused wipe again once the Device Owner answers. Like the tamper
     * checks it ignores the enabled flag: the wipe was already decided.
     */
    private fun retryRejectedWipe() {
        if (!repository.isWipeRetryPending()) return
        if (!dhizukuManager.isDhizukuAvailable()) return
        threatEngine.retryRejectedWipe()
    }

    /**
     * A Keystore failure is not tampering: it latches no tamper flag. One that
     * lasts [com.airgate.data.repository.ProtectedPrefsStore.OPERATIONAL_FAILURE_TICKS]
     * audit ticks in a row starts the same response as a tamper, so a Keystore
     * kept failing cannot hide a change to the stored state for long.
     */
    private fun processKeystoreOutage(): Boolean {
        if (!repository.consumeKeystoreOutage()) return false
        val decided = threatEngine.processStateTamperBreach(
            reason = "The Android Keystore kept failing, so protected state could not be verified",
            keystoreOutage = true
        )
        if (decided) repository.answerTamper()
        return true
    }

    /** True while the armed watchdog has lost its alarm surface; one alarm per loss. */
    private var alarmAccessLost = false

    /** True while the armed watchdog has lost Bluetooth readability; one alarm per loss. */
    private var bluetoothAccessLost = false

    /**
     * Arming needs alarm notifications with full-screen access and, on Android
     * 12+, BLUETOOTH_CONNECT. Either can be revoked in system settings after
     * arming. While armed, a loss raises one alarm (no streak point, no wipe:
     * an OS update can revoke these too), and another only after the access
     * came back and was lost again. Checked again at the next tick while the
     * Keystore cannot read whether the watchdog is armed.
     */
    private fun checkAlarmAccess() {
        val armed = repository.readConfig()?.isEnabled ?: return
        alarmAccessLost = reportLoss(armed && !repository.areNotificationsAllowed(), alarmAccessLost) {
            "Alarm notifications or full-screen alarms were turned off or down for Airgate while armed. Alarms may not show over the lock screen."
        }
        bluetoothAccessLost = reportLoss(armed && !repository.isBluetoothConnectAllowed(), bluetoothAccessLost) {
            "The Nearby devices permission was revoked while armed. Bluetooth activity cannot be detected."
        }
    }

    private fun reportLoss(lost: Boolean, reported: Boolean, reason: () -> String): Boolean {
        if (lost && !reported) {
            val message = reason()
            logWarning(message)
            threatEngine.processProtectionLoss(message)
        }
        return lost
    }

    private fun logWarning(message: String) {
        try {
            Log.w(TAG, message)
        } catch (_: RuntimeException) {
            // Unmocked Log in JVM tests — logging is best-effort.
        }
    }

    private fun processPendingStateTamper(): Boolean {
        if (!repository.consumeStateTamperFlag()) return false
        val decided = threatEngine.processStateTamperBreach(
            reason = "Protected state failed to decrypt (tamper)"
        )
        if (decided) repository.answerTamper()
        return true
    }

    /**
     * Escalates a configured-but-unreadable Armed PIN as tampering with the
     * monitor's credential state.
     *
     * A PIN whose material was set but can no longer be read is indistinguishable
     * from an attacker corrupting the credential blob, and it is the state that
     * bricks app entry: it must ride the always-on tamper leg and escalate through
     * the same [threatEngine.processStateTamperBreach] path as any other
     * protected-state tamper. The failed read latches the store's tamper flag;
     * consuming it here keeps the next cycle's [processPendingStateTamper] from
     * double-firing the same read. A read that failed only because the Keystore
     * did not answer is not a lost PIN: [processKeystoreOutage] counts it.
     *
     * The loss is marked in the store before the response and answered only once
     * the response was decided, so one that could not be decided is not forgotten
     * when a new PIN is set, the PIN key is back or the process ends.
     */
    private fun checkPinCredentialTamper(): Boolean {
        if (repository.readPin() !is StoredPin.Lost) {
            repository.endPinLoss()
            return false
        }
        // First, so a read on another thread latches nothing after the flag is consumed.
        repository.markPinLoss()
        repository.consumeStateTamperFlag()
        val decided = threatEngine.processStateTamperBreach(
            reason = "Armed PIN credential failed to decrypt (tamper)"
        )
        if (decided) repository.answerTamper()
        return true
    }

    private companion object {
        const val TAG = "PostureAudit"
    }
}
