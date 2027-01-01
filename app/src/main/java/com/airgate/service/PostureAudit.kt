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
        val pinTampered = checkPinCredentialTamper()
        repository.storeUnstored()
        retryRejectedWipe()
        threatEngine.reconcileUnreadCountdown()
        checkAlarmAccess()
        // Last, so a Keystore failure met anywhere in this tick counts for this tick.
        val keystoreOutage = processKeystoreOutage()
        return stateTampered || pinTampered || keystoreOutage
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
