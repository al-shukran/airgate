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
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.KeystoreManager
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.defense.SelfDefenseManager
import com.airgate.detector.RadioStateDetector
import com.airgate.detector.SignalListener
import com.airgate.detector.SystemSettingsDetector
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.receiver.GraceWipeReceiver
import com.airgate.receiver.SafetyNetReceiver
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.awaitBackgroundWork
import com.airgate.testutil.drainProtectedWrites
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import java.util.concurrent.Executors

@RunWith(AndroidJUnit4::class)
class ReviewFollowUpTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private class Binder(var granted: Boolean = true) : DhizukuBinderWrapper {
        var wipeCalled = false
        override fun isPermissionGranted(): Boolean = granted
        override fun bindUserService(componentName: android.content.ComponentName, connection: Any): Boolean = true
        override fun setGlobalSetting(admin: android.content.ComponentName, key: String, value: String): Boolean = true
        override fun addUserRestriction(admin: android.content.ComponentName, key: String): Boolean = true
        override fun clearUserRestriction(admin: android.content.ComponentName, key: String): Boolean = true
        override fun wipeDevice(flags: Int): Boolean {
            wipeCalled = true
            return true
        }
    }

    private class Recorder : SignalListener {
        val events = mutableListOf<BreachEvent>()
        override fun onBreachDetected(event: BreachEvent) {
            events.add(event)
        }
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val prefs = InMemorySharedPreferences()
    private val crypto = JvmPrefsCrypto()
    private val binder = Binder()
    private val listener = Recorder()
    private var boot = 1
    private var clockOffsetMs = 0L
    private fun repositoryNow() = SecurityStateRepository(prefs, crypto, bootCountProvider = { boot }) { 0L }
    private lateinit var repository: SecurityStateRepository

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Before
    fun setUp() {
        repository = repositoryNow()
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        arm()
    }

    private fun arm(config: AppConfig = AppConfig(isEnabled = true, dryRunMode = true, clockSkewToleranceMinutes = 5)) {
        repository.saveConfig(config, armedPinVerified = true)
    }

    private fun engine() = ThreatEngine(
        context, repository, DhizukuManager(context, binder),
        alarmNotifier = object : AlarmNotifier(context) {
            override fun launch(event: BreachEvent) = Unit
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

    @Test
    fun `a paused countdown left by an earlier version does not wipe`() {
        arm(AppConfig(isEnabled = false, dryRunMode = false))
        repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)
        repository.setWipeDeadline(1L)

        engine().reconcilePendingWipe()
        engine().executeWipeState(graceElapsed = true)

        assertEquals(false, binder.wipeCalled)
        assertNotEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())
    }

    @Test
    fun `a countdown decided as a real wipe stays real after reset to defaults`() {
        arm(AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 60))
        val engine = engine()
        engine.executeWipeState()
        assertEquals(SecurityState.COUNTDOWN_WIPE, repository.getSecurityState())

        repository.saveConfig(AppConfig())
        engine.executeWipeState(graceElapsed = true)

        assertTrue(binder.wipeCalled)
    }

    @Test
    fun `a new outage after a partial recovery alarms again`() {
        val self = SelfDefenseManager(context, DhizukuManager(context, binder), engine(), "hash", repository)
        binder.granted = false
        repeat(3) { self.checkDeviceOwnerStatus() }
        repository.clearPendingAlarm()
        binder.granted = true
        self.checkDeviceOwnerStatus()
        binder.granted = false

        repeat(3) { self.checkDeviceOwnerStatus() }

        assertTrue(repository.getPendingAlarm() != null)
    }

    private fun clockStep(detector: SystemSettingsDetector) {
        clockOffsetMs += 4 * 60_000L
        detector.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))
    }

    // The baseline is stored on the write thread; a restarted detector reads it once those writes landed.
    private fun settingsDetector(): SystemSettingsDetector {
        drainProtectedWrites()
        return SystemSettingsDetector(context, listener, repositoryNow()) { clockOffsetMs }
    }

    @Test
    fun `clock steps add up across a process restart`() {
        clockStep(settingsDetector())
        clockStep(settingsDetector())

        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), listener.events.map { it.violationType })
    }

    @Test
    fun `clock steps add up across a reboot`() {
        clockStep(settingsDetector())
        boot = 2
        clockOffsetMs = 900_000_000L
        clockStep(settingsDetector())

        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), listener.events.map { it.violationType })
    }

    @Test
    fun `usb debugging left on is reported when the block is turned on`() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.ADB_ENABLED, 1)
        arm(AppConfig(isEnabled = true, blockDebuggingFeatures = false))
        val detector = settingsDetector()
        detector.checkSettingsState()
        listener.events.clear()

        arm(AppConfig(isEnabled = true, blockDebuggingFeatures = true))
        detector.checkSettingsState()

        assertEquals(listOf(ViolationType.ADB_ENABLED_FLIP), listener.events.map { it.violationType })
    }

    @Test
    fun `a radio already on while paused is reported after arming`() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0)
        var armed = false
        val detector = RadioStateDetector(context, listener) { armed }
        detector.checkRadioState()
        detector.onReceive(context, Intent(Intent.ACTION_AIRPLANE_MODE_CHANGED))
        listener.events.clear()

        armed = true
        detector.checkRadioState()

        assertTrue(listener.events.any { it.violationType == ViolationType.AIRPLANE_MODE_OFF })
    }

    @Test
    fun `generation records are separate per key set`() {
        KeystoreManager("masterA", "hmacA").recordStateGeneration(7)

        assertNull(KeystoreManager("masterB", "hmacB").stateGeneration())
        assertNull(KeystoreManager().stateGeneration())
    }

    @Test
    fun `the safety net receiver closes the manager it creates`() {
        val executor = Executors.newSingleThreadExecutor()
        val original = SafetyNetReceiver.managerFactory
        SafetyNetReceiver.managerFactory = { DhizukuManager(it, transactionExecutor = executor) }
        try {
            context.registerReceiver(
                SafetyNetReceiver(),
                android.content.IntentFilter(SafetyNetReceiver.ACTION),
                Context.RECEIVER_NOT_EXPORTED
            )
            context.sendBroadcast(Intent(SafetyNetReceiver.ACTION).setPackage(context.packageName))
            shadowOf(android.os.Looper.getMainLooper()).idle()

            awaitBackgroundWork()

            assertTrue(executor.isShutdown)
        } finally {
            SafetyNetReceiver.managerFactory = original
        }
    }

    @Test
    fun `the grace wipe receiver closes the manager it creates`() {
        val executor = Executors.newSingleThreadExecutor()
        val original = GraceWipeReceiver.managerFactory
        GraceWipeReceiver.managerFactory = { DhizukuManager(it, binder, transactionExecutor = executor) }
        try {
            repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)
            repository.setCountdownLive(false)

            GraceWipeReceiver().executeIfDeadlineReached(context, repository, deadline = 0L, now = 1L)

            assertTrue(executor.isShutdown)
        } finally {
            GraceWipeReceiver.managerFactory = original
        }
    }
}
