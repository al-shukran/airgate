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

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowNfcAdapter
import org.robolectric.shadows.ShadowWifiManager

/**
 * The Wi-Fi hotspot and NFC signals of [RadioStateDetector] through both paths,
 * the state broadcast and the audit-loop poll: one report per on episode, and
 * nothing while the watchdog is not armed.
 */
@RunWith(AndroidJUnit4::class)
@Config(shadows = [HotspotNfcRadioTest.HotspotWifiManager::class])
class HotspotNfcRadioTest {

    /** Robolectric does not model the hotspot state read; this shadow serves a set value. */
    @Implements(WifiManager::class)
    class HotspotWifiManager : ShadowWifiManager() {
        var apState = AP_DISABLED
        var apStateReadFails = false
        var duringRead: () -> Unit = {}

        @Implementation
        protected fun getWifiApState(): Int {
            if (apStateReadFails) throw SecurityException("hotspot state unavailable")
            return apState.also { duringRead() }
        }
    }

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val breaches = mutableListOf<BreachEvent>()
    private var armed = true
    private val detector = RadioStateDetector(
        context,
        object : SignalListener {
            override fun onBreachDetected(event: BreachEvent) {
                breaches.add(event)
            }
        }
    ) { armed }

    private val wifi: HotspotWifiManager
        get() = Shadow.extract(context.getSystemService(WifiManager::class.java))

    private val nfc: ShadowNfcAdapter
        get() = Shadow.extract(NfcAdapter.getDefaultAdapter(context))

    @Before
    fun setUpDevice() {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_NFC, true)
        // Airplane mode on and Bluetooth off (its default) leave only the radios under test.
        Settings.Global.putInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 1)
    }

    @Test
    fun `hotspot broadcast raises one alarm per on episode`() {
        hotspotBroadcast(AP_ENABLING)
        assertEquals(NONE, signals())

        hotspotBroadcast(AP_ENABLED)
        hotspotBroadcast(AP_ENABLED)

        assertEquals(listOf(HOTSPOT), signals())
        assertEquals("WIFI_HOTSPOT", breaches.single().rawMetadata["wireless_interface"])
    }

    @Test
    fun `hotspot already on is raised by the poll once`() {
        wifi.apState = AP_ENABLED

        repeat(3) { detector.checkRadioState() }

        assertEquals(listOf(HOTSPOT), signals())
        assertEquals("RADIO_POLL", breaches.single().rawMetadata["source"])
    }

    @Test
    fun `hotspot episode ends on disabled or failed only`() {
        hotspotBroadcast(AP_ENABLED)
        hotspotBroadcast(AP_DISABLING)
        hotspotBroadcast(AP_ENABLED)
        assertEquals(listOf(HOTSPOT), signals())

        hotspotBroadcast(AP_DISABLED)
        hotspotBroadcast(AP_ENABLED)
        assertEquals(listOf(HOTSPOT, HOTSPOT), signals())

        hotspotBroadcast(AP_FAILED)
        hotspotBroadcast(AP_ENABLED)
        assertEquals(listOf(HOTSPOT, HOTSPOT, HOTSPOT), signals())
    }

    @Test
    fun `hotspot broadcast and poll share one episode`() {
        hotspotBroadcast(AP_ENABLED)
        wifi.apState = AP_ENABLED
        detector.checkRadioState()
        assertEquals(listOf(HOTSPOT), signals())

        wifi.apState = AP_DISABLED
        hotspotBroadcast(AP_DISABLED)
        detector.checkRadioState()
        hotspotBroadcast(AP_ENABLED)
        assertEquals(listOf(HOTSPOT, HOTSPOT), signals())
    }

    @Test
    fun `a failed hotspot read neither raises nor ends the episode`() {
        wifi.apState = AP_ENABLED
        detector.checkRadioState()
        wifi.apStateReadFails = true
        detector.checkRadioState()
        wifi.apStateReadFails = false
        detector.checkRadioState()

        assertEquals(listOf(HOTSPOT), signals())
    }

    @Test
    fun `a broadcast that arrives during the poll's read is not undone by it`() {
        hotspotBroadcast(AP_ENABLED)
        wifi.apState = AP_ENABLED
        // Turned off after the poll has read "on" and before it has applied it.
        val broadcast = Thread { hotspotBroadcast(AP_DISABLED) }
        wifi.duringRead = {
            broadcast.start()
            broadcast.join(500)
        }
        detector.checkRadioState()
        broadcast.join(5_000)
        assertFalse("the broadcast thread ended", broadcast.isAlive)
        wifi.duringRead = {}
        assertEquals("a hotspot already off raises no second alarm", listOf(HOTSPOT), signals())

        hotspotBroadcast(AP_ENABLED)
        assertEquals("the next on episode is reported", listOf(HOTSPOT, HOTSPOT), signals())
    }

    @Test
    fun `a hotspot that failed is off, so the next one is reported by the poll`() {
        wifi.apState = AP_ENABLED
        detector.checkRadioState()
        wifi.apState = AP_FAILED
        repeat(RadioStateDetector.OFF_POLLS_TO_SETTLE) { detector.checkRadioState() }
        wifi.apState = AP_ENABLED
        detector.checkRadioState()

        assertEquals(listOf(HOTSPOT, HOTSPOT), signals())
    }

    @Test
    fun `nfc broadcast raises one alarm per on episode`() {
        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        assertEquals(NONE, signals())

        nfcBroadcast(NfcAdapter.STATE_ON)
        nfcBroadcast(NfcAdapter.STATE_ON)

        assertEquals(listOf(NFC), signals())
        assertEquals("NFC", breaches.single().rawMetadata["wireless_interface"])
    }

    @Test
    fun `nfc already on is raised by the poll once`() {
        nfc.setEnabled(true)

        repeat(3) { detector.checkRadioState() }

        assertEquals(listOf(NFC), signals())
        assertEquals("RADIO_POLL", breaches.single().rawMetadata["source"])
    }

    @Test
    fun `nfc episode ends on off only`() {
        nfcBroadcast(NfcAdapter.STATE_ON)
        nfcBroadcast(NfcAdapter.STATE_TURNING_OFF)
        nfcBroadcast(NfcAdapter.STATE_ON)
        assertEquals(listOf(NFC), signals())

        nfcBroadcast(NfcAdapter.STATE_OFF)
        nfcBroadcast(NfcAdapter.STATE_ON)
        assertEquals(listOf(NFC, NFC), signals())
    }

    @Test
    fun `nfc broadcast and poll share one episode`() {
        nfcBroadcast(NfcAdapter.STATE_ON)
        nfc.setEnabled(true)
        detector.checkRadioState()
        assertEquals(listOf(NFC), signals())

        nfc.setEnabled(false)
        nfcBroadcast(NfcAdapter.STATE_OFF)
        detector.checkRadioState()
        nfcBroadcast(NfcAdapter.STATE_ON)
        assertEquals(listOf(NFC, NFC), signals())
    }

    @Test
    fun `off reads end the episode only once they settle`() {
        wifi.apState = AP_ENABLED
        nfc.setEnabled(true)
        detector.checkRadioState()
        for (offReads in listOf(RadioStateDetector.OFF_POLLS_TO_SETTLE - 1, RadioStateDetector.OFF_POLLS_TO_SETTLE)) {
            assertEquals(listOf(HOTSPOT, NFC), signals())
            wifi.apState = AP_DISABLED
            nfc.setEnabled(false)
            repeat(offReads) { detector.checkRadioState() }
            wifi.apState = AP_ENABLED
            nfc.setEnabled(true)
            detector.checkRadioState()
        }

        assertEquals(listOf(HOTSPOT, NFC, HOTSPOT, NFC), signals())
    }

    @Test
    fun `without an nfc adapter the poll still reports the hotspot`() {
        ShadowNfcAdapter.setNfcHardwareExists(false)
        wifi.apState = AP_ENABLED

        detector.checkRadioState()

        assertEquals(listOf(HOTSPOT), signals())
    }

    @Test
    fun `nothing is raised while not armed and arming reports radios already on`() {
        armed = false
        wifi.apState = AP_ENABLED
        nfc.setEnabled(true)
        hotspotBroadcast(AP_ENABLED)
        nfcBroadcast(NfcAdapter.STATE_ON)
        detector.checkRadioState()
        assertEquals(NONE, signals())

        armed = true
        detector.checkRadioState()
        assertEquals(listOf(HOTSPOT, NFC), signals())
    }

    @Test
    fun `a pause seen by either path ends both episodes`() {
        wifi.apState = AP_ENABLED
        nfc.setEnabled(true)
        detector.checkRadioState()

        armed = false
        detector.checkRadioState()
        armed = true
        detector.checkRadioState()
        assertEquals(listOf(HOTSPOT, NFC, HOTSPOT, NFC), signals())

        armed = false
        nfcBroadcast(NfcAdapter.STATE_ON)
        armed = true
        detector.checkRadioState()
        assertEquals(listOf(HOTSPOT, NFC, HOTSPOT, NFC, HOTSPOT, NFC), signals())
    }

    private fun signals() = breaches.map { it.violationType.name to it.tier }

    private fun hotspotBroadcast(state: Int) = detector.onReceive(
        context,
        Intent("android.net.wifi.WIFI_AP_STATE_CHANGED").putExtra("wifi_state", state)
    )

    private fun nfcBroadcast(state: Int) = detector.onReceive(
        context,
        Intent(NfcAdapter.ACTION_ADAPTER_STATE_CHANGED).putExtra(NfcAdapter.EXTRA_ADAPTER_STATE, state)
    )

    private companion object {
        const val AP_DISABLING = 10
        const val AP_DISABLED = 11
        const val AP_ENABLING = 12
        const val AP_ENABLED = 13
        const val AP_FAILED = 14

        val HOTSPOT = "WIFI_HOTSPOT_ENABLED" to ResponseTier.ALARM_STREAK
        val NFC = "NFC_ENABLED" to ResponseTier.ALARM_STREAK
        val NONE = emptyList<Pair<String, ResponseTier>>()
    }
}
