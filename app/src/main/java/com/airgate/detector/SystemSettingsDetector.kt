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

package com.airgate.detector

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.SystemClock
import android.provider.Settings
import android.telephony.TelephonyManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ViolationType
import java.util.UUID
import kotlinx.coroutines.Deferred
import kotlin.math.abs

class SystemSettingsDetector(
    private val context: Context,
    private val listener: SignalListener,
    private val repository: SecurityStateRepository,
    // Wall clock minus the monotonic clock. elapsedRealtime() cannot be adjusted
    // by the user, so a change in this offset is the size of a manual clock change.
    private val clockOffsetProvider: () -> Long = { System.currentTimeMillis() - SystemClock.elapsedRealtime() }
) : BroadcastReceiver() {

    // The offset when the clock was last judged: at first start, then at each
    // alarm. Measuring every change against this baseline (not against the
    // previous change) adds up a series of small steps, so a clock moved a few
    // minutes at a time still alarms once the total passes the tolerance. It is
    // stored, so a restart or reboot does not start the sum again. Guarded by
    // [clockLock]: the broadcast and the poll run on different threads.
    private val clockLock = Any()
    @Volatile
    private var clockBaselineMs: Long? = restoreClockBaseline()

    // Last state seen by the settings poll; null when unknown. A breach fires
    // only on a change to "on", so a state that stays on does not re-run the
    // response every poll. The trackers are cleared while the watchdog is paused,
    // so a state already on when the watchdog is armed is reported on the first
    // poll after arming.
    private var lastAdbEnabled: Boolean? = null
    private var lastDevOptionsEnabled: Boolean? = null
    private var lastSimPresent: Boolean? = null
    private var lastBlockDebugging: Boolean? = null

    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_TIME_CHANGED, Intent.ACTION_TIMEZONE_CHANGED -> {
                // Keeps the process up until the baseline is stored.
                val pending = goAsync()
                val stored = judgeClock(intent.action.orEmpty(), storeShift = true)
                // Null when called outside a broadcast.
                stored?.invokeOnCompletion { pending?.finish() } ?: pending?.finish()
            }
            "android.intent.action.SIM_STATE_CHANGED" -> {
                // An air-gapped device must have NO SIM. Only raise a breach when a SIM
                // is actually present on a slot; ABSENT/NOT_READY fire on boot, airplane
                // mode and radio restarts, which the user cannot control.
                val simState = intent.getStringExtra("ss")
                if (isSimPresentState(simState)) {
                    listener.onBreachDetected(
                        breachOf(
                            ViolationType.SIM_STATE_CHANGED,
                            mapOf("action" to intent.action.orEmpty(), "sim_state" to simState.orEmpty())
                        )
                    )
                }
            }
        }
    }

    /**
     * clockSkewTolerance gate: raises a breach when the wall clock moved by more
     * than the configured tolerance in total since the baseline, and starts the
     * sum again. Pure timezone changes do not move the epoch at all. A shift
     * within the tolerance is stored only when [storeShift] is set (a broadcast),
     * so the poll does no write while the clock stays put. Returns the store
     * write, or null when nothing was stored. While the Keystore cannot read the
     * tolerance or the stored baseline, the next poll judges the clock.
     */
    private fun judgeClock(source: String, storeShift: Boolean): Deferred<Unit>? = synchronized(clockLock) {
        val config = repository.readConfig() ?: return null
        val baselineMs = clockBaselineMs ?: restoreClockBaseline()?.also { clockBaselineMs = it } ?: return null
        val toleranceMs = config.clockSkewToleranceMinutes.coerceAtLeast(1) * 60_000L
        val currentOffsetMs = clockOffsetProvider()
        val skewMs = abs(currentOffsetMs - baselineMs)
        when {
            skewMs > toleranceMs -> {
                clockBaselineMs = currentOffsetMs
                saveClockBaseline(currentOffsetMs, 0L).also {
                    listener.onBreachDetected(
                        breachOf(
                            ViolationType.SYSTEM_CLOCK_CHANGED,
                            mapOf("action" to source, "skewMs" to skewMs.toString(), "toleranceMs" to toleranceMs.toString())
                        )
                    )
                }
            }
            storeShift -> saveClockBaseline(baselineMs, currentOffsetMs - baselineMs)
            else -> null
        }
    }

    /**
     * The stored baseline when it was saved in this boot. The offset changes with
     * every boot, so after a reboot only the shift already counted carries over.
     * The boot is named by its id; the boot count (which the shell can write) is
     * used only where the id cannot be read, and to read records saved before
     * the id. A shift made while the process was down is judged by the next poll.
     * Null, storing nothing, when the Keystore cannot read the record now.
     */
    private fun restoreClockBaseline(): Long? {
        val offset = clockOffsetProvider()
        val record = repository.readNow { repository.getClockBaseline().orEmpty() } ?: return null
        val parts = record.ifEmpty { null }?.split(':')
        val bootNames = listOfNotNull(repository.currentBootId(), repository.currentBootCount()?.toString())
        val baseline = parts?.getOrNull(1)?.toLongOrNull()
        val drift = parts?.getOrNull(2)?.toLongOrNull() ?: 0L
        val restored = if (baseline != null && parts[0] in bootNames) {
            baseline
        } else {
            offset - drift
        }
        storeClockBaseline("${bootName()}:$restored:${offset - restored}")
        return restored
    }

    private fun bootName(): String? = repository.currentBootId() ?: repository.currentBootCount()?.toString()

    private fun saveClockBaseline(baselineMs: Long, driftMs: Long): Deferred<Unit> =
        storeClockBaseline("${bootName()}:$baselineMs:$driftMs")

    // The detector is built on the main thread, and a protected write does
    // keystore work: it runs on the write thread, in order.
    private fun storeClockBaseline(record: String): Deferred<Unit> = repository.queueClockBaseline(record)

    fun getIntentFilter(): IntentFilter {
        return IntentFilter().apply {
            addAction(Intent.ACTION_TIME_CHANGED)
            addAction(Intent.ACTION_TIMEZONE_CHANGED)
            addAction("android.intent.action.SIM_STATE_CHANGED")
        }
    }

    /**
     * Polls the states that have no reliable broadcast: USB debugging, developer
     * options, and a SIM card already in a slot (the SIM broadcast fires only on
     * a change, so a card present at start would never be seen).
     *
     * Only a positive reading raises a breach. A setting Android does not let
     * the app read stays unknown and is never taken as proof of safety; the
     * debugging policy itself is verified by PostureAudit.
     *
     * The clock is judged on every poll, armed or not, as a broadcast would be:
     * a clock moved while the process was down sends no broadcast to it.
     */
    fun checkSettingsState() {
        judgeClock("poll", storeShift = false)
        val config = repository.getConfig()
        if (!config.isEnabled) {
            lastAdbEnabled = null
            lastDevOptionsEnabled = null
            lastSimPresent = null
            lastBlockDebugging = null
            return
        }
        // Reports are ignored while debugging is allowed, so turning the block on
        // reports a setting that was left on.
        if (config.blockDebuggingFeatures && lastBlockDebugging == false) {
            lastAdbEnabled = null
            lastDevOptionsEnabled = null
        }
        lastBlockDebugging = config.blockDebuggingFeatures

        val adbEnabled = readGlobalFlag(Settings.Global.ADB_ENABLED)
        if (adbEnabled == true && lastAdbEnabled != true) {
            listener.onBreachDetected(breachOf(ViolationType.ADB_ENABLED_FLIP, mapOf("adb_enabled" to "1")))
        }
        lastAdbEnabled = adbEnabled

        val devOptionsEnabled = readGlobalFlag(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        if (devOptionsEnabled == true && lastDevOptionsEnabled != true) {
            listener.onBreachDetected(breachOf(ViolationType.DEVELOPER_OPTIONS_TOGGLE, mapOf("dev_options" to "1")))
        }
        lastDevOptionsEnabled = devOptionsEnabled

        val simSlots = presentSimSlots()
        val simPresent = simSlots?.isNotEmpty()
        if (simPresent == true && lastSimPresent != true) {
            listener.onBreachDetected(
                breachOf(ViolationType.SIM_STATE_CHANGED, mapOf("source" to "poll", "slots" to simSlots.joinToString(",")))
            )
        }
        lastSimPresent = simPresent
    }

    private fun readGlobalFlag(name: String): Boolean? = runCatching {
        Settings.Global.getInt(context.contentResolver, name) != 0
    }.getOrNull()

    /** Slots holding a SIM card, or null when the telephony state cannot be read. */
    private fun presentSimSlots(): List<Int>? = runCatching {
        val telephony = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            ?: return null
        @Suppress("DEPRECATION")
        val slots = telephony.phoneCount
        (0 until slots).filter { isSimPresentState(telephony.getSimState(it)) }
    }.getOrNull()

    private fun breachOf(type: ViolationType, rawMetadata: Map<String, String>) = BreachEvent(
        id = UUID.randomUUID().toString(),
        timestamp = System.currentTimeMillis(),
        violationType = type,
        tier = type.defaultTier,
        weight = type.defaultWeight,
        rawMetadata = rawMetadata
    )
}
