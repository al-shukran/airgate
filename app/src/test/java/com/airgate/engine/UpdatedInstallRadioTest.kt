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
import android.nfc.NfcManager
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
import com.airgate.testutil.afterRestart
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowNfcAdapter

/**
 * A hotspot or NFC already on at the first armed start after an update raises
 * the alarm at every start, without a threat point, until that radio was seen
 * off once. From then on, and on a fresh install, it is scored. Detector, engine
 * and store run together, with a live (not Dry-Run) config.
 */
@RunWith(AndroidJUnit4::class)
@Config(shadows = [HotspotWifiManager::class, UpdatedInstallRadioTest.UnreachableNfcManager::class])
class UpdatedInstallRadioTest {

    /** Gives no adapter while [adapterMissing] is set, as when the NFC service cannot be reached. */
    @Implements(NfcManager::class)
    class UnreachableNfcManager {
        @RealObject
        private lateinit var manager: NfcManager
        var adapterMissing = false

        @Implementation
        protected fun getDefaultAdapter(): NfcAdapter? =
            if (adapterMissing) null
            else Shadow.directlyOn<NfcAdapter, NfcManager>(manager, NfcManager::class.java, "getDefaultAdapter")
    }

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

    /**
     * Refuses to store the exemption records while [refuse] is set, manifest reads
     * while [failManifest] is set, and the state-anchor lookup while [failAnchor] is set.
     */
    private class RecordRefusingCrypto(private val crypto: JvmPrefsCrypto) : PrefsCrypto by crypto {
        var refuse = false
        var failManifest = false
        var failAnchor = false
        override fun isStateAnchored(): Boolean {
            check(!failAnchor) { "keystore unavailable" }
            return crypto.isStateAnchored()
        }
        override fun encrypt(data: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray> {
            check(!refuse || !String(aad).startsWith("update_exemption")) { "keystore unavailable" }
            check(!failManifest || String(aad) != MANIFEST_PREF_KEY) { "keystore unavailable" }
            return crypto.encrypt(data, aad)
        }
        override fun hmac(data: ByteArray): ByteArray {
            check(!failManifest || !String(data, Charsets.ISO_8859_1).startsWith(MANIFEST_PREF_KEY)) {
                "keystore unavailable"
            }
            return crypto.hmac(data)
        }
    }

    private val context: Context = ApplicationProvider.getApplicationContext()
    private var prefs = InMemorySharedPreferences()
    private var crypto = RecordRefusingCrypto(JvmPrefsCrypto())
    private var binder = Binder()
    private val alarms = mutableListOf<ViolationType>()
    private var elapsed = 0L

    /** Runs when the detector reports, before the engine handles it. */
    private var onReport: () -> Unit = {}
    private lateinit var repository: SecurityStateRepository
    private lateinit var detector: RadioStateDetector
    private lateinit var engine: ThreatEngine

    /** The Paranoid preset (Threat Limit 1), live, with an alert limit that one alarm uses up. */
    private val paranoid = AppConfig.aggressivePreset().copy(dryRunMode = false, notificationsPerBreach = 1)

    private val wifi: HotspotWifiManager
        get() = Shadow.extract(context.getSystemService(WifiManager::class.java))
    private val nfcManager: UnreachableNfcManager
        get() = Shadow.extract(context.getSystemService(NfcManager::class.java))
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
        repository = SecurityStateRepository(prefs, crypto, updatedInstallProvider = { updated }) { elapsed }
        engine = ThreatEngine(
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
                override fun onBreachDetected(event: BreachEvent) {
                    onReport()
                    engine.processBreach(event)
                }
            },
            onSeenOff = repository::endUpdateExemption,
            isArmed = { repository.getConfig().isEnabled }
        )
    }

    private fun arm(config: AppConfig) {
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        assertEquals(config, repository.saveConfig(config, armedPinVerified = true))
    }

    private fun poll(times: Int = 1) = repeat(times) { detector.checkRadioState() }

    private fun hotspotBroadcast(state: Int, mode: Int? = null, modeKey: String = "wifi_ap_mode") =
        detector.onReceive(
            context, Intent("android.net.wifi.WIFI_AP_STATE_CHANGED").putExtra("wifi_state", state).apply {
                if (mode != null) putExtra(modeKey, mode)
            }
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
    fun `every later start with the radio still on alarms again and never wipes`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll(times = 10)

        repeat(3) {
            start(updated = true)
            poll(times = 10)
        }

        assertEquals("$type", List(4) { type }, alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `off reads that do not settle leave the radio exempt`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll()
        for (offReads in listOf(1, RadioStateDetector.OFF_POLLS_TO_SETTLE - 1)) {
            setOn(type, false)
            poll(offReads)
            setOn(type, true)
            poll()
        }
        assertEquals("$type is still in its first episode", listOf(type), alarms)
        assertNoPointAndNoWipe()

        start(updated = true)
        poll()

        assertEquals("$type", listOf(type, type), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `reads that fail never count as off`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        failReads(type, true)
        poll(times = 2 * RadioStateDetector.OFF_POLLS_TO_SETTLE)
        failReads(type, false)
        setOn(type, true)
        poll()

        assertEquals("$type", listOf(type), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `on again right after an off broadcast alarms again without a point`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll()

        broadcast(type, on = false)
        broadcast(type, on = true)

        assertEquals("$type", listOf(type, type), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `an off broadcast starts the count of off reads again`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll()
        setOn(type, false)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE - 1)
        broadcast(type, on = false)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE - 1)
        setOn(type, true)
        poll()

        assertEquals("$type", listOf(type, type), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a restart of the NFC service alarms again without a point`() {
        start(updated = true)
        arm(paranoid)
        nfc.setEnabled(true)
        poll()

        nfcBroadcast(NfcAdapter.STATE_TURNING_OFF)
        nfcBroadcast(NfcAdapter.STATE_OFF)
        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        nfcBroadcast(NfcAdapter.STATE_ON)

        assertEquals(listOf(NFC, NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `90 seconds of off reads without a broadcast leave the radio exempt`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll()
        setOn(type, false)
        poll(times = 9)
        setOn(type, true)
        poll()

        assertEquals("$type", listOf(type), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `NFC that takes long to start keeps the exemption`() {
        start(updated = true)
        arm(paranoid)
        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        poll(times = 24)
        nfcBroadcast(NfcAdapter.STATE_ON)

        assertEquals(listOf(NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `NFC that failed to start and is on later adds a point after an hour of off polls`() {
        start(updated = true)
        arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))
        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        nfcBroadcast(NfcAdapter.STATE_OFF)
        nfc.setEnabled(false)
        poll(times = 360)

        assertFalse("the exemption ended", repository.isExemptAfterUpdate(NFC) == true)
        nfc.setEnabled(true)
        poll()

        assertEquals(listOf(NFC), alarms)
        assertEquals(1, repository.getStreak())
        assertFalse("wiped", binder.wipeCalled)
    }

    @Test
    fun `an NFC start announced while paused keeps the exemption`() {
        start(updated = true)
        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        arm(paranoid)
        poll(times = 24)
        nfc.setEnabled(true)
        poll()

        assertEquals(listOf(NFC), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `NFC that has started is seen off by settled off reads`() {
        val started = listOf<() -> Unit>(
            { arm(paranoid); nfcBroadcast(NfcAdapter.STATE_ON) },
            { arm(paranoid); nfc.setEnabled(true); poll() },
            { nfcBroadcast(NfcAdapter.STATE_ON); arm(paranoid) }
        )
        for (isStarted in started) {
            prefs = InMemorySharedPreferences()
            binder = Binder()
            start(updated = true)
            nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
            isStarted()
            assertNoPointAndNoWipe()
            nfc.setEnabled(false)
            poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)
            nfc.setEnabled(true)
            poll()

            assertTrue(binder.wipeCalled)
        }
    }

    @Test
    fun `on again after settled off reads wipes at Threat Limit 1`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll()
        setOn(type, false)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)
        assertNoPointAndNoWipe()

        setOn(type, true)
        poll()

        assertTrue("$type", binder.wipeCalled)
        assertEquals("$type", 1, repository.getStreak())
    }

    @Test
    fun `a radio seen off stays scored after a restart`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)

        start(updated = true)
        setOn(type, true)
        poll()

        assertTrue("$type", binder.wipeCalled)
    }

    @Test
    fun `one radio seen off leaves the other one exempt`() = forEachRadio { type ->
        val other = if (type == NFC) HOTSPOT else NFC
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)

        assertEquals("$type", listOf(type), alarms)
        assertNoPointAndNoWipe()

        setOn(other, true)
        poll()
        assertTrue("$other", binder.wipeCalled)
    }

    @Test
    fun `an off state sent while the phone shuts down leaves the radio exempt`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll()

        detector.onReceive(context, Intent(Intent.ACTION_SHUTDOWN))
        broadcast(type, on = false)
        setOn(type, false)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)

        start(updated = true)
        setOn(type, true)
        poll()

        assertEquals("$type", listOf(type, type), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a switch-off that arrives during the alarm does not score the alarm`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        val off = Thread {
            setOn(type, false)
            poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)
        }
        onReport = {
            off.start()
            off.join(500)
        }
        poll()
        onReport = {}
        off.join()

        assertEquals("$type", listOf(type), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a local-only hotspot ending does not end the tethered hotspot episode`() {
        // On an updated install with the tethered hotspot on and still exempt.
        start(updated = true)
        arm(paranoid)
        wifi.apState = AP_ENABLED
        poll()
        assertEquals("first alarm", listOf(HOTSPOT), alarms)

        hotspotBroadcast(AP_ENABLED, AP_MODE_LOCAL_ONLY)
        hotspotBroadcast(AP_DISABLED, AP_MODE_LOCAL_ONLY)
        poll()

        assertEquals(
            "the tethered hotspot stayed on: alarms=$alarms streak=${repository.getStreak()} wipe=${binder.wipeCalled}",
            listOf(HOTSPOT), alarms
        )
        assertNoPointAndNoWipe()

        // On a radio already scored, the same broadcast reports the hotspot that stayed on again.
        prefs = InMemorySharedPreferences()
        crypto = RecordRefusingCrypto(JvmPrefsCrypto())
        binder = Binder()
        alarms.clear()
        start(updated = false)
        arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))
        wifi.apState = AP_ENABLED
        poll()
        hotspotBroadcast(AP_ENABLED, AP_MODE_LOCAL_ONLY)
        hotspotBroadcast(AP_DISABLED, AP_MODE_LOCAL_ONLY)
        poll()

        assertEquals("the scored hotspot is reported once", listOf(HOTSPOT), alarms)
        assertEquals(1, repository.getStreak())

        // An off broadcast of the tethered hotspot leaves the episode while a local-only hotspot is on.
        prefs = InMemorySharedPreferences()
        crypto = RecordRefusingCrypto(JvmPrefsCrypto())
        binder = Binder()
        alarms.clear()
        start(updated = true)
        arm(paranoid)
        wifi.apState = AP_DISABLED
        hotspotBroadcast(AP_ENABLED, AP_MODE_LOCAL_ONLY)
        hotspotBroadcast(AP_DISABLED)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)
        hotspotBroadcast(AP_ENABLED, AP_MODE_LOCAL_ONLY)

        assertEquals("the local-only hotspot stayed on", listOf(HOTSPOT), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a local-only hotspot ending with the Android 11 mode extra does not end the tethered hotspot episode`() {
        // Android 11 and later name the AP mode extra android.net.wifi.extra.WIFI_AP_MODE.
        start(updated = true)
        arm(paranoid)
        wifi.apState = AP_ENABLED
        poll()
        assertEquals("first alarm", listOf(HOTSPOT), alarms)

        hotspotBroadcast(AP_ENABLED, AP_MODE_LOCAL_ONLY, AP_MODE_EXTRA_API30)
        hotspotBroadcast(AP_DISABLED, AP_MODE_LOCAL_ONLY, AP_MODE_EXTRA_API30)
        poll()

        assertEquals(
            "the tethered hotspot stayed on: alarms=$alarms streak=${repository.getStreak()} wipe=${binder.wipeCalled}",
            listOf(HOTSPOT), alarms
        )
        assertNoPointAndNoWipe()

        // On a radio already scored, the same broadcast reports the hotspot that stayed on again.
        prefs = InMemorySharedPreferences()
        crypto = RecordRefusingCrypto(JvmPrefsCrypto())
        binder = Binder()
        alarms.clear()
        start(updated = false)
        arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))
        wifi.apState = AP_ENABLED
        poll()
        hotspotBroadcast(AP_ENABLED, AP_MODE_LOCAL_ONLY, AP_MODE_EXTRA_API30)
        hotspotBroadcast(AP_DISABLED, AP_MODE_LOCAL_ONLY, AP_MODE_EXTRA_API30)
        poll()

        assertEquals("the scored hotspot is reported once", listOf(HOTSPOT), alarms)
        assertEquals(1, repository.getStreak())

        // An off broadcast of the tethered hotspot leaves the episode while a local-only hotspot is on.
        prefs = InMemorySharedPreferences()
        crypto = RecordRefusingCrypto(JvmPrefsCrypto())
        binder = Binder()
        alarms.clear()
        start(updated = true)
        arm(paranoid)
        wifi.apState = AP_DISABLED
        hotspotBroadcast(AP_ENABLED, AP_MODE_LOCAL_ONLY, AP_MODE_EXTRA_API30)
        hotspotBroadcast(AP_DISABLED)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)
        hotspotBroadcast(AP_ENABLED, AP_MODE_LOCAL_ONLY, AP_MODE_EXTRA_API30)

        assertEquals("the local-only hotspot stayed on", listOf(HOTSPOT), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a local-only hotspot is not seen off by the poll, which cannot read it`() {
        start(updated = true)
        arm(paranoid)
        broadcast(HOTSPOT, on = true)
        poll(times = 2 * RadioStateDetector.OFF_POLLS_TO_SETTLE)

        start(updated = true)
        broadcast(HOTSPOT, on = true)

        assertEquals(listOf(HOTSPOT, HOTSPOT), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `the alarm of a scored radio keeps its alert limit`() = forEachRadio { type ->
        start(updated = true)
        arm(live.copy(notificationsPerBreach = 1))
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)

        repeat(3) {
            broadcast(type, on = true)
            broadcast(type, on = false)
        }

        assertEquals("$type", listOf(type), alarms)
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

    /** On, then off without a broadcast, then a start that reads as off for longer than the off count, then on. */
    private fun restartNfcWithoutOffBroadcast() {
        nfc.setEnabled(true)
        poll()
        nfc.setEnabled(false)
        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        poll(times = 2 * RadioStateDetector.OFF_POLLS_TO_SETTLE)
        nfc.setEnabled(true)
        poll()
    }

    @Test
    fun `an exempt NFC that announces a start alarms again when on, and stays exempt`() {
        start(updated = true)
        arm(paranoid)

        restartNfcWithoutOffBroadcast()

        assertEquals(listOf(NFC, NFC), alarms)
        assertTrue(repository.isExemptAfterUpdate(NFC) == true)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a scored NFC that announces a start alarms again when on`() {
        start(updated = false)
        arm(live.copy(notificationsPerBreach = 2))

        restartNfcWithoutOffBroadcast()

        assertEquals(listOf(NFC, NFC), alarms)
    }

    /** NFC on, more than a day, then [restart] and NFC on again; returns the points before and after. */
    private fun pointsAcrossRestart(restart: () -> Unit): List<Int> {
        nfc.setEnabled(true)
        poll()
        val before = repository.getStreak()
        elapsed += 25 * 60 * 60 * 1000L
        restart()
        nfc.setEnabled(true)
        nfcBroadcast(NfcAdapter.STATE_ON)
        poll()
        return listOf(before, repository.getStreak())
    }

    /** The NFC process restarts while NFC stays on: a start is announced, and [offReads] polls meet it before it is up. */
    private fun restartNfcThatStaysOn(offReads: Int) {
        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        nfc.setEnabled(offReads == 0)
        poll(times = maxOf(offReads, 1))
    }

    @Test
    fun `a scored NFC that stays on through a restart without an off broadcast is still in its episode`() {
        for (offReads in listOf(0, 1, RadioStateDetector.OFF_POLLS_TO_SETTLE - 1)) {
            prefs = InMemorySharedPreferences()
            alarms.clear()
            start(updated = false)
            arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))

            assertEquals("$offReads off reads", listOf(1, 1), pointsAcrossRestart { restartNfcThatStaysOn(offReads) })
            assertEquals("$offReads off reads", listOf(NFC), alarms)
        }
    }

    @Test
    fun `an exempt NFC that stays on through a restart without an off broadcast is still in its episode`() {
        start(updated = true)
        arm(paranoid)

        assertEquals(listOf(0, 0), pointsAcrossRestart { restartNfcThatStaysOn(offReads = 1) })

        assertEquals(listOf(NFC), alarms)
        assertTrue(repository.isExemptAfterUpdate(NFC) == true)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a scored NFC that restarts with an off broadcast starts a new episode`() {
        start(updated = false)
        arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))

        val points = pointsAcrossRestart {
            nfcBroadcast(NfcAdapter.STATE_OFF)
            nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        }

        assertEquals(listOf(1, 2), points)
        assertEquals(listOf(NFC, NFC), alarms)
    }

    @Test
    fun `a scored NFC off without a broadcast adds a point after a start that never ended`() {
        start(updated = false)
        arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))

        val points = pointsAcrossRestart {
            nfc.setEnabled(false)
            nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
            poll(times = 360)
        }

        assertEquals(listOf(1, 2), points)
        assertEquals(listOf(NFC, NFC), alarms)
    }

    @Test
    fun `a scored NFC unreadable before its start announcement starts a new episode when on`() {
        start(updated = false)
        arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))

        val points = pointsAcrossRestart {
            unreadablePoll(RadioStateDetector.OFF_POLLS_TO_SETTLE)
            announceNfcStart()
        }

        assertEquals(listOf(1, 2), points)
        assertEquals(listOf(NFC, NFC), alarms)
    }

    private fun announceNfcStart() = nfcBroadcast(NfcAdapter.STATE_TURNING_ON)

    /** [times] polls that find no NFC adapter. */
    private fun unreadablePoll(times: Int = 1) {
        nfcManager.adapterMissing = true
        poll(times)
        nfcManager.adapterMissing = false
    }

    /** NFC goes off without a broadcast, and its start is announced: how the polls meet it until it is on again. */
    private val offWithAnnouncedStart: Map<String, () -> Unit> = buildMap {
        val settled = RadioStateDetector.OFF_POLLS_TO_SETTLE
        for (polls in listOf(settled, 360)) put("$polls unreadable polls") { announceNfcStart(); unreadablePoll(polls) }
        put("off and unreadable polls") { announceNfcStart(); repeat(settled / 2) { poll(); unreadablePoll() } }
        put("a start announced between off polls") { poll(settled - 1); announceNfcStart(); poll(settled - 1) }
    }

    /** NFC goes off without a broadcast while a hung start is announced again and again before it settles. */
    private val offWithRepeatingStart: Map<String, () -> Unit> = buildMap {
        val settled = RadioStateDetector.OFF_POLLS_TO_SETTLE
        for (polls in settled - 3 until settled) {
            put("a start announced before every $polls off polls") { repeat(33) { announceNfcStart(); poll(polls) } }
        }
    }

    @Test
    fun `a scored NFC off without a broadcast adds a point however its start reads`() {
        for ((name, polls) in offWithAnnouncedStart + offWithRepeatingStart) {
            prefs = InMemorySharedPreferences()
            alarms.clear()
            start(updated = false)
            arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))

            assertEquals(name, listOf(1, 2), pointsAcrossRestart { nfc.setEnabled(false); polls() })
            assertEquals(name, listOf(NFC, NFC), alarms)
        }
    }

    @Test
    fun `an exempt NFC off without a broadcast during a slow or unreadable start alarms again, and stays exempt`() {
        for ((name, polls) in offWithAnnouncedStart) {
            prefs = InMemorySharedPreferences()
            alarms.clear()
            start(updated = true)
            arm(paranoid)

            assertEquals(name, listOf(0, 0), pointsAcrossRestart { nfc.setEnabled(false); polls() })
            assertEquals(name, listOf(NFC, NFC), alarms)
            assertTrue(name, repository.isExemptAfterUpdate(NFC) == true)
            assertNoPointAndNoWipe()
        }
    }

    @Test
    fun `an exempt NFC with a start announced again and again begins to count off polls once the start settles`() {
        for ((name, polls) in offWithRepeatingStart) {
            prefs = InMemorySharedPreferences()
            alarms.clear()
            start(updated = true)
            arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))

            val points = pointsAcrossRestart { nfc.setEnabled(false); polls() }

            assertEquals(name, listOf(0, 1), points)
            assertEquals(name, listOf(NFC, NFC), alarms)
            assertFalse(name, repository.isExemptAfterUpdate(NFC) == true)
            assertFalse(name, binder.wipeCalled)
        }
    }

    @Test
    fun `an exempt NFC whose start never reads on ends the exemption after 30 off polls`() {
        start(updated = true)
        arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))
        nfcBroadcast(NfcAdapter.STATE_TURNING_ON)
        nfc.setEnabled(false)
        poll(times = RadioStateDetector.NFC_START_POLLS_TO_SETTLE - 1)
        assertTrue("still starting", repository.isExemptAfterUpdate(NFC) == true)
        poll()
        assertFalse("the exemption ended", repository.isExemptAfterUpdate(NFC) == true)
        nfc.setEnabled(true)
        poll()

        assertEquals(listOf(NFC), alarms)
        assertEquals(1, repository.getStreak())
        assertFalse("wiped", binder.wipeCalled)
    }

    @Test
    fun `NFC that stays on through a restart with fewer unreadable or off polls is still in its episode`() {
        for (updated in listOf(false, true)) for (count in listOf(0, 1, RadioStateDetector.OFF_POLLS_TO_SETTLE - 1)) {
            for (unreadable in listOf(false, true)) {
                val name = "updated=$updated count=$count unreadable=$unreadable"
                prefs = InMemorySharedPreferences()
                alarms.clear()
                start(updated)
                arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))

                val points = pointsAcrossRestart {
                    announceNfcStart()
                    nfc.setEnabled(false)
                    if (unreadable) unreadablePoll(count) else poll(count)
                }

                assertEquals(name, if (updated) listOf(0, 0) else listOf(1, 1), points)
                assertEquals(name, listOf(NFC), alarms)
                assertEquals(name, updated, repository.isExemptAfterUpdate(NFC) == true)
            }
        }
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
    fun `an off seen while paused leaves the radio exempt`() = forEachRadio { type ->
        start(updated = true)
        broadcast(type, on = false)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)

        arm(paranoid)
        setOn(type, true)
        poll()

        assertEquals("$type", listOf(type), alarms)
        assertNoPointAndNoWipe()
    }

    @Test
    fun `a fresh install with the radio on wipes at Threat Limit 1`() = forEachRadio { type ->
        start(updated = false)
        arm(paranoid)
        setOn(type, true)

        poll()

        assertEquals("$type", 1, repository.getStreak())
        assertTrue("$type", binder.wipeCalled)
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
    fun `a fresh install whose first exemption record write is refused is still scored`() {
        // The first write of the exemption records is refused; every later operation works.
        crypto.refuse = true
        start(updated = false)
        crypto.refuse = false

        // A later start still counts as fresh and writes the records.
        prefs = prefs.afterRestart()
        start(updated = false)
        arm(paranoid)
        nfc.setEnabled(true)
        poll()

        assertEquals(1, repository.getStreak())
        assertTrue(binder.wipeCalled)
    }

    @Test
    fun `a fresh install whose state anchor cannot be read is still scored`() = forEachRadio { type ->
        // The first open's state-anchor lookup fails; every later operation works.
        crypto.failAnchor = true
        start(updated = false)
        crypto.failAnchor = false

        // Protected state is stored, so a later start no longer counts as fresh.
        arm(paranoid)
        // Each audit check writes the exemption records kept in memory.
        repository.storeUnstored()

        prefs = prefs.afterRestart()
        start(updated = false)
        arm(paranoid)
        setOn(type, true)
        poll()

        assertEquals("$type", 1, repository.getStreak())
        assertTrue("$type", binder.wipeCalled)
    }

    @Test
    fun `a manifest that cannot be read leaves the point waiting and scores it once readable`() {
        start(updated = false)
        arm(paranoid)
        wifi.apState = AP_ENABLED
        val manifest = prefs.getString(MANIFEST_PREF_KEY, null)!!
        prefs.edit().putString(MANIFEST_PREF_KEY, "damaged").commit()
        crypto.failManifest = true

        poll()

        assertEquals(listOf(HOTSPOT), alarms)
        assertEquals("the point waits", HOTSPOT, repository.waitingBreach)
        assertFalse("wiped", binder.wipeCalled)

        crypto.failManifest = false
        prefs.edit().putString(MANIFEST_PREF_KEY, manifest).commit()
        engine.reconcileUnreadCountdown()

        assertEquals(1, repository.getStreak())
        assertTrue("wiped at Threat Limit 1", binder.wipeCalled)
        assertNull(repository.waitingBreach)
    }

    @Test
    fun `a seen-off whose write is refused still scores the radio when it is on again`() = forEachRadio { type ->
        start(updated = true)
        arm(paranoid)
        setOn(type, true)
        poll()

        crypto.refuse = true
        setOn(type, false)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)
        crypto.refuse = false
        setOn(type, true)
        poll()

        assertTrue("$type", binder.wipeCalled)
        assertEquals("$type", 1, repository.getStreak())
    }

    @Test
    fun `a seen off that cannot be stored is kept in memory and stored by a later off poll`() = forEachRadio { type ->
        start(updated = true)
        arm(live.copy(wipeThreshold = 5, notificationsPerBreach = 5))
        crypto.refuse = true
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)
        setOn(type, true)
        poll()
        assertEquals("$type is scored while the write is refused", 1, repository.getStreak())
        assertFalse("wiped", binder.wipeCalled)

        setOn(type, false)
        poll(times = RadioStateDetector.OFF_POLLS_TO_SETTLE)
        crypto.refuse = false
        poll()
        assertFalse("read as tampering", repository.consumeStateTamperFlag())

        prefs = prefs.afterRestart()
        start(updated = true)
        assertFalse("$type is scored after a restart", repository.isExemptAfterUpdate(type) == true)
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

    /** Runs [test] for the hotspot and for NFC, each with everything off and nothing stored. */
    private fun forEachRadio(test: (ViolationType) -> Unit) {
        for (type in listOf(HOTSPOT, NFC)) {
            prefs = InMemorySharedPreferences()
            crypto = RecordRefusingCrypto(JvmPrefsCrypto())
            binder = Binder()
            alarms.clear()
            setOn(HOTSPOT, false)
            setOn(NFC, false)
            test(type)
        }
    }

    private fun setOn(type: ViolationType, on: Boolean) {
        if (type == NFC) nfc.setEnabled(on) else wifi.apState = if (on) AP_ENABLED else AP_DISABLED
    }

    private fun failReads(type: ViolationType, fail: Boolean) {
        if (type == NFC) nfcManager.adapterMissing = fail else wifi.apStateReadFails = fail
    }

    private fun broadcast(type: ViolationType, on: Boolean) = when {
        type == NFC -> nfcBroadcast(if (on) NfcAdapter.STATE_ON else NfcAdapter.STATE_OFF)
        else -> hotspotBroadcast(if (on) AP_ENABLED else AP_DISABLED)
    }

    private companion object {
        const val AP_DISABLED = 11
        const val AP_ENABLED = 13
        const val AP_MODE_LOCAL_ONLY = 2
        const val AP_MODE_EXTRA_API30 = "android.net.wifi.extra.WIFI_AP_MODE"
        const val MANIFEST_PREF_KEY = "protected_key_manifest"
        val HOTSPOT = ViolationType.WIFI_HOTSPOT_ENABLED
        val NFC = ViolationType.NFC_ENABLED
        val live = AppConfig(isEnabled = true, dryRunMode = false)
    }
}
