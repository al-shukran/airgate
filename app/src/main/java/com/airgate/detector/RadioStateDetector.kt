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

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.nfc.NfcManager
import android.provider.Settings
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.ViolationType
import java.util.UUID

/**
 * Detects radio-state violations: airplane mode switched off, Bluetooth
 * activity, the Wi-Fi hotspot on and NFC on. Two mechanisms feed the same
 * episode latches:
 *
 *  1. The broadcast receiver (the fast path): a state-change broadcast fires
 *     when a radio is *toggled* while the process is alive.
 *  2. [checkRadioState], the poll backstop (runs on the 10s audit loop): reads
 *     the live adapter/setting state. Without it, a service start (boot or
 *     START_STICKY restart) with a radio already on or airplane mode already
 *     off can go undetected — the broadcasts announce transitions.
 *
 * Both paths share a "report once per episode" latch per signal, so whichever
 * mechanism observes the start of an episode first reports it and the other
 * stays silent; only a definitive return to the safe state opens the latch.
 */
class RadioStateDetector(
    private val context: Context,
    private val listener: SignalListener,
    /**
     * Called when the hotspot or NFC was seen off ([SwitchEpisode]), again at each
     * poll while it stays off. In order with the reports to [listener].
     */
    private val onSeenOff: (ViolationType) -> Unit = {},
    private val isArmed: () -> Boolean = { true }
) : BroadcastReceiver() {

    // The broadcast receiver runs on the service's receiver thread while the
    // poll runs on the audit thread, so the episode latches are guarded. A live
    // read is made under the same lock: a broadcast handled between the read and
    // the latch would otherwise be undone by the older value.
    private val radioLatchLock = Any()
    private var bluetoothReported = false
    private var airplaneReported = false
    private val hotspot = SwitchEpisode(ViolationType.WIFI_HOTSPOT_ENABLED)
    private val nfc = SwitchEpisode(ViolationType.NFC_ENABLED, unreadableEndsEpisode = true)

    /** The last hotspot broadcast said on; kept while paused, because no later read tells. */
    private var hotspotAnnouncedOn = false

    /** A local-only hotspot was announced on and has not ended; the hotspot read does not include it. */
    private var localOnlyOn = false

    /**
     * NFC announced that it turns on and was not on since. A start that is slow or
     * tried again reads as off for minutes, so off readings do not count toward the
     * exemption until then; settled ones, or ones that fail, still end the alarm
     * episode. An off broadcast after the start, or [NFC_START_POLLS_TO_SETTLE]
     * polls without an on one, ends the latch too: a start that failed or hung must
     * not hold the exemption for good. Kept while paused, like [hotspotAnnouncedOn].
     */
    private var nfcStarting = false

    /**
     * Polls since NFC started turning on, while [nfcStarting] holds. A repeated start
     * announcement does not reset it. Holds [radioLatchLock].
     */
    private var nfcStartPolls = 0
    private var shuttingDown = false

    /**
     * The on episode of the hotspot or NFC, reported once. The radio counts as
     * seen off only when [OFF_POLLS_TO_SETTLE] polls in a row read it as off, which
     * also ends the episode. Fewer are no proof: NFC also reads as off while its
     * service starts, restarts or does not answer. For NFC, [OFF_POLLS_TO_SETTLE]
     * polls in a row that do not read it on, unreadable ones included and whether
     * or not a start was announced, end the episode too, so a long unreadable
     * stretch cannot carry the old episode into a new start; they do not count as
     * seen off. An off broadcast ends the episode alone, because a restart of NFC
     * sends it too: the next on raises the alarm again. NFC announcing that it turns
     * on says nothing about off or on, so it neither ends the episode nor starts
     * the count again: a restart can send it without an off broadcast while NFC
     * stays on, and a start that hangs sends it again and again. Every call holds
     * [radioLatchLock].
     */
    private inner class SwitchEpisode(
        private val type: ViolationType,
        private val unreadableEndsEpisode: Boolean = false
    ) {
        private var reported = false
        private var offPolls = 0
        private var notOnPolls = 0

        /**
         * One live reading, null when unreadable or in transition. A reading that is
         * not on ends the episode once [OFF_POLLS_TO_SETTLE] in a row are seen: off
         * readings alone for the hotspot, and also unreadable ones for NFC or while
         * the radio is [starting]. Only settled off readings outside a start end the
         * update exemption. True when a new episode starts.
         */
        fun onPoll(on: Boolean?, starting: Boolean = false): Boolean {
            offPolls = if (on == false) minOf(offPolls + 1, OFF_POLLS_TO_SETTLE) else 0
            val notOn = on == false || (on == null && (starting || unreadableEndsEpisode))
            notOnPolls = if (notOn) minOf(notOnPolls + 1, OFF_POLLS_TO_SETTLE) else 0
            if (notOnPolls == OFF_POLLS_TO_SETTLE) reported = false
            if (offPolls == OFF_POLLS_TO_SETTLE) {
                // Android 8 turns NFC off while the phone shuts down, and it is on
                // again after the restart: that says nothing about the owner's choice.
                if (!shuttingDown && !starting) onSeenOff(type)
            }
            return on == true && report()
        }

        /** The same for one state broadcast. The polls that read off are counted again from here. */
        fun onBroadcast(on: Boolean?): Boolean {
            offPolls = 0
            notOnPolls = 0
            if (on == false) reported = false
            return on == true && report()
        }

        fun reset() {
            reported = false
            offPolls = 0
            notOnPolls = 0
        }

        private fun report(): Boolean {
            if (reported) return false
            reported = true
            return true
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action
        val hotspotState = intent.getIntExtra(EXTRA_WIFI_AP_STATE, UNKNOWN_STATE)
        val hotspotMode = intent.getIntExtra(
            EXTRA_WIFI_AP_MODE, intent.getIntExtra(EXTRA_WIFI_AP_MODE_API30, UNKNOWN_STATE)
        )
        val nfcState = intent.getIntExtra(NfcAdapter.EXTRA_ADAPTER_STATE, UNKNOWN_STATE)
        synchronized(radioLatchLock) {
            if (action == Intent.ACTION_SHUTDOWN) shuttingDown = true
            if (action == ACTION_WIFI_AP_STATE_CHANGED) {
                if (hotspotMode == WIFI_AP_MODE_LOCAL_ONLY) {
                    localOnlyOn = isHotspotOn(hotspotState) ?: localOnlyOn
                } else {
                    hotspotAnnouncedOn = isHotspotOn(hotspotState) ?: hotspotAnnouncedOn
                }
            }
            if (action == NfcAdapter.ACTION_ADAPTER_STATE_CHANGED) {
                when (nfcState) {
                    NfcAdapter.STATE_TURNING_ON -> {
                        // A start announced again while it is already starting does not restart its poll count.
                        if (!nfcStarting) nfcStartPolls = 0
                        nfcStarting = true
                    }
                    NfcAdapter.STATE_ON -> nfcStarting = false
                    // A start that failed ends with an off state: off polls count again.
                    NfcAdapter.STATE_OFF -> nfcStarting = false
                }
            }
        }
        if (!isArmed()) {
            resetLatches()
            return
        }
        val bluetoothState = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
        // The airplane-mode setting is authoritative only for the airplane
        // broadcast (which fires on a real toggle). The raw (nullable) read is
        // passed through to the episode latch so an unreadable setting never
        // opens an episode — identical to the poll's failure semantics. Only the
        // broadcast decision function below coerces a failed read to airplane-ON
        // (safe), so a read error never fabricates a breach.
        var rawAirplaneOn: Boolean? = null

        // The state-change broadcasts consult the shared episode latches: the
        // latch moves even when nothing is emitted (e.g. airplane turning back on
        // clears it), and an already-reported episode is never reported a second
        // time. Reported under the lock, so an off seen by the other path right
        // after it stays behind it.
        synchronized(radioLatchLock) {
            val shouldEmit = when (action) {
                Intent.ACTION_AIRPLANE_MODE_CHANGED -> {
                    rawAirplaneOn = readAirplaneModeOn()
                    resolveAirplaneState(airplaneReported, rawAirplaneOn).also { airplaneReported = it.nextReported }.shouldEmit
                }
                BluetoothAdapter.ACTION_STATE_CHANGED ->
                    resolveBluetoothState(bluetoothReported, bluetoothState).also { bluetoothReported = it.nextReported }.shouldEmit
                ACTION_WIFI_AP_STATE_CHANGED -> {
                    val on = isHotspotOn(hotspotState)
                    // An off broadcast of the local-only hotspot says nothing about the
                    // tethered hotspot, which only its own broadcast and the poll read: it
                    // counts as off only when the tethered hotspot does not read as on. An
                    // off broadcast of the tethered hotspot leaves the episode while a
                    // local-only hotspot is still on.
                    val otherHotspotOn = if (hotspotMode == WIFI_AP_MODE_LOCAL_ONLY) {
                        readHotspotOn(context) == true
                    } else {
                        localOnlyOn
                    }
                    if (on == false && otherHotspotOn) false else hotspot.onBroadcast(on)
                }
                NfcAdapter.ACTION_ADAPTER_STATE_CHANGED ->
                    nfcState != NfcAdapter.STATE_TURNING_ON && nfc.onBroadcast(isNfcOn(nfcState))
                else -> true
            }
            val isAirplaneModeOn = action == Intent.ACTION_AIRPLANE_MODE_CHANGED && (rawAirplaneOn ?: true)

            resolveBreach(action, isAirplaneModeOn, bluetoothState, hotspotState, nfcState)
                ?.takeIf { shouldEmit }
                ?.let(listener::onBreachDetected)
        }
    }

    /**
     * Periodic poll of the live radio state. Covers the gap the broadcasts
     * cannot: a service start (boot or restart) with a radio already on or
     * airplane mode already off need not produce a transition broadcast, so
     * without this the violation may never be raised. Runs on the audit loop's
     * background thread, guarded against the main-thread receiver via
     * [radioLatchLock].
     */
    fun checkRadioState() {
        // Nothing is reported while paused, so a radio already on must not count
        // as reported once the watchdog is armed.
        if (!isArmed()) {
            resetLatches()
            return
        }
        val (bluetoothState, bluetoothResult) = synchronized(radioLatchLock) {
            val state = readBluetoothState()
            state to resolveBluetoothState(bluetoothReported, state).also { bluetoothReported = it.nextReported }
        }
        if (bluetoothResult.shouldEmit) {
            listener.onBreachDetected(bluetoothPollBreach(bluetoothState))
        }

        val airplaneResult = synchronized(radioLatchLock) {
            resolveAirplaneState(airplaneReported, readAirplaneModeOn()).also { airplaneReported = it.nextReported }
        }
        if (airplaneResult.shouldEmit) {
            listener.onBreachDetected(airplanePollBreach())
        }

        synchronized(radioLatchLock) {
            val state = readHotspotState(context)
            // A local-only hotspot reads as off here: only its broadcast says when it ends.
            val on = isHotspotOn(state).takeUnless { it == false && (hotspotAnnouncedOn || localOnlyOn) }
            if (hotspot.onPoll(on)) listener.onBreachDetected(hotspotPollBreach(state))
        }
        synchronized(radioLatchLock) {
            val on = readNfcEnabled(context)
            if (on == true) {
                nfcStarting = false
            } else if (nfcStarting && ++nfcStartPolls >= NFC_START_POLLS_TO_SETTLE) {
                // A start that hangs without an on or off state ends its latch too.
                nfcStarting = false
            }
            if (nfc.onPoll(on, starting = nfcStarting)) listener.onBreachDetected(nfcPollBreach())
        }
    }

    private fun resetLatches() {
        synchronized(radioLatchLock) {
            bluetoothReported = false
            airplaneReported = false
            hotspot.reset()
            nfc.reset()
        }
    }

    private fun readBluetoothState(): Int {
        return try {
            context.getSystemService(BluetoothManager::class.java)?.adapter?.state
                ?: BluetoothAdapter.ERROR
        } catch (e: Exception) {
            // A thrown read (e.g. BLUETOOTH_CONNECT denied) is not evidence the
            // radio is off: mapped to ERROR, which neither fires a breach nor
            // moves the latch, so the next poll re-attempts the read. The
            // framework's other failure mode — a Bluetooth-stack outage — returns
            // STATE_OFF rather than throwing, and the episode latch treats that
            // as a definitive off: the same still-on radio is then reported again
            // on the next poll. That duplicate is the accepted fail-safe trade-off
            // (a security monitor over-reports rather than under-reports); it can
            // never turn a real off into a reported-on.
            BluetoothAdapter.ERROR
        }
    }

    private fun readAirplaneModeOn(): Boolean? {
        return try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.AIRPLANE_MODE_ON,
                0
            ) != 0
        } catch (e: Exception) {
            null
        }
    }

    fun getIntentFilter(): IntentFilter {
        return IntentFilter().apply {
            TRUSTED_BROADCAST_ACTIONS.forEach(::addAction)
        }
    }

    companion object {
        // Hotspot broadcast and state values: system API of WifiManager that the
        // public SDK does not declare.
        private const val ACTION_WIFI_AP_STATE_CHANGED = "android.net.wifi.WIFI_AP_STATE_CHANGED"
        private const val EXTRA_WIFI_AP_STATE = "wifi_state"
        // The AP mode extra is "wifi_ap_mode" on Android 10 and below, and
        // "android.net.wifi.extra.WIFI_AP_MODE" from Android 11.
        private const val EXTRA_WIFI_AP_MODE = "wifi_ap_mode"
        private const val EXTRA_WIFI_AP_MODE_API30 = "android.net.wifi.extra.WIFI_AP_MODE"
        private const val WIFI_AP_MODE_LOCAL_ONLY = 2
        private const val WIFI_AP_STATE_DISABLED = 11
        private const val WIFI_AP_STATE_ENABLED = 13
        private const val WIFI_AP_STATE_FAILED = 14
        private const val UNKNOWN_STATE = -1

        /** Polls in a row (about two minutes) that must read the hotspot or NFC as off before it counts as off. */
        internal const val OFF_POLLS_TO_SETTLE = 12

        /**
         * Polls (about five minutes) after NFC started turning on that may not read on before
         * the start latch ends: a start that never reports an on or off state, announced once
         * or again and again, must not hold the update exemption for good. Longer than a slow
         * start (24 polls in the tests).
         */
        internal const val NFC_START_POLLS_TO_SETTLE = 30

        /**
         * State of the tethered hotspot, or [UNKNOWN_STATE] when it cannot be read.
         * `getWifiApState` is a system API missing from the public SDK that apps
         * holding ACCESS_WIFI_STATE can call: the non-SDK lists published for
         * API 29 to 36 allow it, so plain reflection works. A local-only hotspot is
         * not part of this read; only its broadcast reports it.
         */
        internal fun readHotspotState(context: Context): Int {
            return try {
                val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
                WifiManager::class.java.getMethod("getWifiApState").invoke(wifiManager) as Int
            } catch (e: Exception) {
                UNKNOWN_STATE
            }
        }

        /** Whether the tethered hotspot is on; null when it cannot be read. */
        internal fun readHotspotOn(context: Context): Boolean? =
            readHotspotState(context).takeIf { it != UNKNOWN_STATE }?.let { it == WIFI_AP_STATE_ENABLED }

        /** Whether NFC is on; a phone without NFC reads as off, a failed read as null. */
        internal fun readNfcEnabled(context: Context): Boolean? {
            return try {
                val adapter = context.getSystemService(NfcManager::class.java)?.defaultAdapter
                when {
                    adapter != null -> adapter.isEnabled
                    context.packageManager.hasSystemFeature(PackageManager.FEATURE_NFC) -> null
                    else -> false
                }
            } catch (e: Exception) {
                null
            }
        }

        /**
         * Outcome of one radio-state observation for either mechanism: whether a
         * breach must be emitted now, and the reported value the caller must
         * remember for the shared episode latch.
         */
        internal data class RadioStateResult(
            val shouldEmit: Boolean,
            val nextReported: Boolean
        )

        /**
         * Pure decision logic for the airplane-mode episode latch, keyed on the
         * observed setting. A breach fires only when airplane mode is off and the
         * episode has not yet been reported, so a sustained airplane-off state
         * never re-fires on every poll tick. Airplane mode ON always re-arms the
         * latch (a later off is a fresh episode), and a null (unreadable) setting
         * — a failed read — leaves it untouched so a read blip never forgets an
         * off radio. Free of Android framework calls so every branch is
         * unit-testable.
         */
        internal fun resolveAirplaneState(
            previousReported: Boolean,
            airplaneOn: Boolean?
        ): RadioStateResult {
            return when (airplaneOn) {
                null -> RadioStateResult(shouldEmit = false, nextReported = previousReported)
                true -> RadioStateResult(shouldEmit = false, nextReported = false)
                false -> RadioStateResult(
                    shouldEmit = !previousReported,
                    nextReported = true
                )
            }
        }

        /**
         * Pure decision logic for the bluetooth episode latch, keyed on the
         * adapter state. A breach fires only when the radio is live (ON or
         * TURNING_ON) and the episode has not yet been reported. Only definitive
         * states move the latch: ON / TURNING_ON report, OFF clears, and the
         * transitional-off / error states (including a thrown read mapped to
         * ERROR) leave it untouched, so a thrown read never forgets an on radio.
         * A definitive STATE_OFF clears the episode even when it was caused by a
         * Bluetooth-stack blip rather than a real off — that is indistinguishable
         * at this layer, and the resulting re-report of a still-on radio is the
         * accepted fail-safe trade-off. Free of Android framework calls so every
         * branch is unit-testable.
         */
        internal fun resolveBluetoothState(
            previousReported: Boolean,
            bluetoothState: Int
        ): RadioStateResult {
            val live = bluetoothState == BluetoothAdapter.STATE_ON ||
                bluetoothState == BluetoothAdapter.STATE_TURNING_ON
            val nextReported = when (bluetoothState) {
                BluetoothAdapter.STATE_ON,
                BluetoothAdapter.STATE_TURNING_ON -> true
                BluetoothAdapter.STATE_OFF -> false
                else -> previousReported
            }
            return RadioStateResult(
                shouldEmit = live && !previousReported,
                nextReported = nextReported
            )
        }

        // FAILED is off: the platform sends it when the hotspot could not start or
        // broke down, and no DISABLED has to follow it.
        private fun isHotspotOn(state: Int): Boolean? = when (state) {
            WIFI_AP_STATE_ENABLED -> true
            WIFI_AP_STATE_DISABLED, WIFI_AP_STATE_FAILED -> false
            else -> null
        }

        private fun isNfcOn(state: Int): Boolean? = when (state) {
            NfcAdapter.STATE_ON -> true
            NfcAdapter.STATE_OFF -> false
            else -> null
        }

        /**
         * Pure decision logic for one incoming broadcast: maps an action (plus the
         * framework-observed state) to an optional [BreachEvent]. Kept free of
         * Android framework calls so every branch is unit-testable. Actions outside
         * the trusted set (including vendor/custom FM actions) resolve to null.
         */
        internal fun resolveBreach(
            action: String?,
            isAirplaneModeOn: Boolean,
            bluetoothState: Int,
            hotspotState: Int = UNKNOWN_STATE,
            nfcState: Int = UNKNOWN_STATE
        ): BreachEvent? {
            return when (action) {
                Intent.ACTION_AIRPLANE_MODE_CHANGED ->
                    if (isAirplaneModeOn) {
                        null
                    } else {
                        breachOf(
                            ViolationType.AIRPLANE_MODE_OFF,
                            rawMetadata = mapOf("action" to action.orEmpty())
                        )
                    }

                BluetoothAdapter.ACTION_STATE_CHANGED ->
                    if (bluetoothState == BluetoothAdapter.STATE_ON ||
                        bluetoothState == BluetoothAdapter.STATE_TURNING_ON
                    ) {
                        breachOf(
                            ViolationType.BLUETOOTH_ACTIVITY,
                            rawMetadata = mapOf(
                                "wireless_interface" to "BLUETOOTH",
                                "state" to bluetoothState.toString()
                            )
                        )
                    } else {
                        null
                    }

                BluetoothDevice.ACTION_FOUND,
                BluetoothAdapter.ACTION_DISCOVERY_STARTED,
                BluetoothDevice.ACTION_BOND_STATE_CHANGED ->
                    // Discovery/found/bond events are passive proximity noise: nearby
                    // devices trigger them constantly, and they only occur while BT is
                    // already ON (which fires its own alarm above). Log them for audit
                    // only; the ALARM tier is reserved for the BT-ON transition.
                    breachOf(
                        ViolationType.BLUETOOTH_ACTIVITY,
                        rawMetadata = mapOf("action" to action.orEmpty()),
                        tier = ResponseTier.LOG_ONLY
                    )

                ACTION_WIFI_AP_STATE_CHANGED ->
                    if (isHotspotOn(hotspotState) == true) {
                        breachOf(
                            ViolationType.WIFI_HOTSPOT_ENABLED,
                            rawMetadata = mapOf(
                                "wireless_interface" to "WIFI_HOTSPOT",
                                "state" to hotspotState.toString()
                            )
                        )
                    } else {
                        null
                    }

                NfcAdapter.ACTION_ADAPTER_STATE_CHANGED ->
                    if (isNfcOn(nfcState) == true) {
                        breachOf(
                            ViolationType.NFC_ENABLED,
                            rawMetadata = mapOf(
                                "wireless_interface" to "NFC",
                                "state" to nfcState.toString()
                            )
                        )
                    } else {
                        null
                    }

                else -> null
            }
        }

        /**
         * Builds the poll-sourced BLUETOOTH_ACTIVITY breach so the metadata is
         * testable on the JVM. Distinct from the broadcast-sourced breach (which
         * rides [resolveBreach]) via the RADIO_POLL source.
         */
        internal fun bluetoothPollBreach(bluetoothState: Int): BreachEvent = breachOf(
            ViolationType.BLUETOOTH_ACTIVITY,
            rawMetadata = mapOf(
                "wireless_interface" to "BLUETOOTH",
                "state" to bluetoothState.toString(),
                "source" to "RADIO_POLL"
            )
        )

        /**
         * Builds the poll-sourced AIRPLANE_MODE_OFF breach so the metadata is
         * testable on the JVM. Distinct from the broadcast-sourced breach (which
         * rides [resolveBreach]) via the RADIO_POLL source.
         */
        internal fun airplanePollBreach(): BreachEvent = breachOf(
            ViolationType.AIRPLANE_MODE_OFF,
            rawMetadata = mapOf("source" to "RADIO_POLL")
        )

        private fun hotspotPollBreach(hotspotState: Int): BreachEvent = breachOf(
            ViolationType.WIFI_HOTSPOT_ENABLED,
            rawMetadata = mapOf(
                "wireless_interface" to "WIFI_HOTSPOT",
                "state" to hotspotState.toString(),
                "source" to "RADIO_POLL"
            )
        )

        private fun nfcPollBreach(): BreachEvent = breachOf(
            ViolationType.NFC_ENABLED,
            rawMetadata = mapOf("wireless_interface" to "NFC", "source" to "RADIO_POLL")
        )

        private fun breachOf(
            violationType: ViolationType,
            rawMetadata: Map<String, String>,
            tier: ResponseTier = violationType.defaultTier
        ): BreachEvent {
            return BreachEvent(
                id = UUID.randomUUID().toString(),
                timestamp = System.currentTimeMillis(),
                violationType = violationType,
                tier = tier,
                weight = violationType.defaultWeight,
                rawMetadata = rawMetadata
            )
        }

        /**
         * The only broadcast actions this receiver listens for. Each one is a
         * system broadcast on the protected-broadcast list, so only the system
         * (or a privileged component) can originate it. Vendor and custom
         * broadcast actions are deliberately not registered: they are not
         * protected, so any installed app could spoof them into this exported
         * receiver and fabricate breaches that feed the alarm and wipe paths.
         */
        internal val TRUSTED_BROADCAST_ACTIONS: List<String> = listOf(
            Intent.ACTION_AIRPLANE_MODE_CHANGED,
            BluetoothAdapter.ACTION_STATE_CHANGED,
            BluetoothDevice.ACTION_FOUND,
            BluetoothAdapter.ACTION_DISCOVERY_STARTED,
            BluetoothDevice.ACTION_BOND_STATE_CHANGED,
            ACTION_WIFI_AP_STATE_CHANGED,
            NfcAdapter.ACTION_ADAPTER_STATE_CHANGED,
            Intent.ACTION_SHUTDOWN
        )
    }

}
