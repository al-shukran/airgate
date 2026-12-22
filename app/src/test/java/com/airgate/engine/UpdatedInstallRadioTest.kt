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
import android.content.Intent
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.detector.HotspotNfcRadioTest.HotspotWifiManager
import com.airgate.detector.RadioStateDetector
import com.airgate.detector.SignalListener
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowNfcAdapter

/**
 * A hotspot or NFC already on at the first armed start after an update raises
 * the alarm without a threat point; every later event, and every event on a
 * fresh install, is scored. Detector, engine and store run together, with a
 * live (not Dry-Run) config.
 */
@RunWith(AndroidJUnit4::class)
@Config(shadows = [HotspotWifiManager::class])
class UpdatedInstallRadioTest {

    private class Binder : DhizukuBinderWrapper {
        var wipeCalled = false
        override fun isPermissionGranted(): Boolean = true
        override fun bindUserService(componentName: android.content.ComponentName, connection: Any): Boolean = true
        override fun setGlobalSetting(admin: android.content.ComponentName, key: String, value: String): Boolean = true
        override fun addUserRestriction(admin: android.content.ComponentName, key: String): Boolean = true
        override fun clearUserRestriction(admin: android.content.ComponentName, key: String): Boolean = true
        override fun wipeDevice(flags: Int): Boolean {
            wipeCalled = true
            return true
        }
    }

    /** Refuses to store the exemption records while [refuse] is set. */
    private class RecordRefusingCrypto(private val crypto: JvmPrefsCrypto) : PrefsCrypto by crypto {
        var refuse = false
        override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> {
            check(!refuse || !String(aad).startsWith("update_exemption")) { "keystore unavailable" }
            return crypto.encrypt(data, aad)
        }
    }

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val prefs = InMemorySharedPreferences()
    private val crypto = RecordRefusingCrypto(JvmPrefsCrypto())
    private val binder = Binder()
    private val alarms = mutableListOf<ViolationType>()
    private lateinit var repository: SecurityStateRepository
    private lateinit var detector: RadioStateDetector
    private val paranoid = AppConfig.aggressivePreset().copy(dryRunMode = false)

    private val wifi: HotspotWifiManager
        get() = Shadow.extract(context.getSystemService(WifiManager::class.java))
    private val nfc: ShadowNfcAdapter
        get() = Shadow.extract(NfcAdapter.getDefaultAdapter(context))

    @Before
    fun setUpDevice() {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_NFC, true)
        // Airplane mode on and Bluetooth off (its default) leave only the radios under test.
        Settings.Global.putInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 1)
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    /** A process start: a new store, engine and detector over the same stored state. */
    private fun start(updated: Boolean) {
        repository = SecurityStateRepository(prefs, crypto, updatedInstallProvider = { updated }) { 0L }
        val engine = ThreatEngine(
            context, repository, DhizukuManager(context, binder),
            alarmNotifier = object : AlarmNotifier(context) {
                override fun launch(event: BreachEvent) {
                    alarms.add(event.violationType)
                }
                override fun launchCountdown() = Unit
                override fun launchWipeFailure() = Unit
            },
            graceWipeScheduler = object : GraceWipeScheduler(context, { 0L }) {
                override fun canScheduleExactAlarms() = true
                override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
                override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
                override fun cancel() = Unit
            }
        )
        detector = RadioStateDetector(
            context,
            object : SignalListener {
                override fun onBreachDetected(event: BreachEvent) = engine.processBreach(event)
            },
            onSettledOff = repository::endUpdateExemption,
            isArmed = { repository.getConfig().isEnabled }
        )
    }

    private fun arm(config: AppConfig) {
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        assertEquals(config, repository.saveConfig(config, armedPinVerified = true))
    }

    private fun poll(times: Int = 1) = repeat(times) { detector.checkRadioState() }

    private fun hotspotBroadcast(state: Int) = detector.onReceive(
        context, Intent("android.net.wifi.WIFI_AP_STATE_CHANGED").putExtra("wifi_state", state)
    )

    private fun nfcBroadcast(state: Int) = detector.onReceive(
        context, Intent(NfcAdapter.ACTION_ADAPTER_STATE_CHANGED).putExtra(NfcAdapter.EXTRA_ADAPTER_STATE, state)
    )

    private fun assertNoPointAndNoWipe() {
        assertEquals(0, repository.getStreak())
        assertFalse("wiped", binder.wipeCalled)
        assertEquals(SecurityState.ARMED_COMPLIANT, repository.getSecurityState())
        assertEquals(0L, repository.getWipeDeadline())
        assertFalse(repository.isWipeRetryPending())
    }

    @Test
    fun `after an update the poll alarms once for each radio already on and never wipes`() {
        start(updated = true)
        arm(paranoid)
        wifi.apState = AP_ENABLED
        nfc.setEnabled(true)

        poll(times = 3)

        assertEquals(listOf(HOTSPOT, NFC), alarms)
        assertEquals("NFC turned on", repository.getPendingAlarm()?.description)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `after an update a broadcast delivered at registration alarms once and never wipes`() {
        start(updated = true)
        arm(paranoid)
        wifi.apState = AP_ENABLED
        nfc.setEnabled(true)

        hotspotBroadcast(AP_ENABLED)
        nfcBroadcast(NfcAdapter.STATE_ON)
        poll(times = 3)

        assertEquals(listOf(HOTSPOT, NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `after an update with a grace window there is no countdown`() {
        start(updated = true)
        arm(paranoid.copy(graceWindowSeconds = 60))
        nfc.setEnabled(true)

        poll()

        assertEquals(listOf(NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `the next start with NFC still on counts a point`() {
        start(updated = true)
        arm(live)
        nfc.setEnabled(true)
        poll()
        assertNoPointAndNoWipe()

        start(updated = true)
        poll()

        assertEquals(1, repository.getStreak())
        assertEquals(listOf(NFC, NFC), alarms)
    }

    @Test
    fun `the next start with NFC still on wipes at Threat Limit 1`() {
        start(updated = true)
        arm(paranoid)
        nfc.setEnabled(true)
        poll()
        assertNoPointAndNoWipe()

        start(updated = true)
        poll()

        assertTrue(binder.wipeCalled)
    }

    @Test
    fun `off and on again after the first alarm counts a point`() {
        for (type in listOf(NFC, HOTSPOT)) {
            start(updated = true)
            arm(live)
            repository.resetStreak()
            setOn(type, true)
            poll()
            assertEquals("$type", 0, repository.getStreak())

            setOn(type, false)
            poll()
            setOn(type, true)
            poll()

            assertEquals("$type", 1, repository.getStreak())
            setOn(type, false)
        }
    }

    @Test
    fun `a radio off at the first start counts a point when it is turned on later`() {
        start(updated = true)
        arm(live)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)

        nfcBroadcast(NfcAdapter.STATE_ON)

        assertEquals(1, repository.getStreak())
    }

    @Test
    fun `NFC that reads as off while it is still starting keeps the exemption`() {
        start(updated = true)
        arm(paranoid)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE - 1)

        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        nfcBroadcast(NfcAdapter.STATE_ON)

        assertEquals(listOf(NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a first start while paused keeps the exemption for the first armed one`() {
        start(updated = true)
        nfc.setEnabled(true)
        poll(times = 10)
        assertEquals(emptyList<ViolationType>(), alarms)

        start(updated = true)
        arm(paranoid)
        poll()

        assertEquals(listOf(NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a fresh install with NFC on takes a point`() {
        start(updated = false)
        arm(live)
        nfc.setEnabled(true)

        poll()

        assertEquals(1, repository.getStreak())
        assertEquals(listOf(NFC), alarms)
    }

    @Test
    fun `an update of a fresh install of this version has no exemption`() {
        // Opened once, never armed.
        start(updated = false)

        start(updated = true)
        arm(live)
        nfc.setEnabled(true)
        poll()

        assertEquals(1, repository.getStreak())
    }

    @Test
    fun `stored state of an earlier version is an update whatever the install times say`() {
        start(updated = true)
        arm(paranoid)

        start(updated = false)
        nfc.setEnabled(true)
        poll()

        assertEquals(listOf(NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a record that cannot be stored costs a point and never wipes`() {
        start(updated = true)
        arm(paranoid)
        nfc.setEnabled(true)
        crypto.refuse = true
        poll()
        assertNoPointAndNoWipe()

        start(updated = true)
        poll()

        assertEquals(listOf(NFC, NFC), alarms)
        assertNoPointAndNoWipe()
        assertFalse("read as tampering", repository.consumeStateTamperFlag())
    }

    @Test
    fun `an alarm that was not raised keeps the exemption`() {
        start(updated = true)
        arm(paranoid)
        repository.setSecurityState(SecurityState.WIPING)
        nfc.setEnabled(true)
        poll()
        assertEquals(emptyList<ViolationType>(), alarms)
        repository.setSecurityState(SecurityState.ARMED_COMPLIANT)

        start(updated = true)
        poll()

        assertEquals(listOf(NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `the install times tell an update from a first install`() {
        val info = shadowOf(context.packageManager).getInternalMutablePackageInfo(context.packageName)
        info.firstInstallTime = 2_000L
        info.lastUpdateTime = 2_000L
        assertFalse(SecurityStateRepository.isUpdatedInstall(context))

        info.lastUpdateTime = 3_000L
        assertTrue(SecurityStateRepository.isUpdatedInstall(context))

        // The clock was set back before the update.
        info.lastUpdateTime = 1_000L
        assertTrue(SecurityStateRepository.isUpdatedInstall(context))
    }

    private fun setOn(type: ViolationType, on: Boolean) {
        if (type == NFC) nfc.setEnabled(on) else wifi.apState = if (on) AP_ENABLED else AP_DISABLED
    }

    private companion object {
        const val AP_DISABLED = 11
        const val AP_ENABLED = 13
        val HOTSPOT = ViolationType.WIFI_HOTSPOT_ENABLED
        val NFC = ViolationType.NFC_ENABLED
        val live = AppConfig(isEnabled = true, dryRunMode = false)
    }
}
