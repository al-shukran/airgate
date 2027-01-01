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

import android.app.NotificationManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.destroyAndWait
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController

/**
 * The alarm siren and vibration belong to the foreground service, not to the alarm screen:
 * an alarm whose notification and activity launch are unavailable still sounds and
 * vibrates, and the stored end of the alarm (disarm, acknowledgement or WIPING) stops both.
 */
@RunWith(AndroidJUnit4::class)
class AlarmSirenServiceTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext<Context>()

    private val soundStarts = AtomicInteger(0)
    private val soundStops = AtomicInteger(0)
    private val vibrationStarts = AtomicInteger(0)
    private val vibrationStops = AtomicInteger(0)

    private val siren = AlarmSiren(
        startSound = { soundStarts.incrementAndGet() },
        stopSound = { soundStops.incrementAndGet() },
        startVibration = { vibrationStarts.incrementAndGet() },
        stopVibration = { vibrationStops.incrementAndGet() }
    )

    @Before
    fun setUp() {
        AlarmSiren.install(null)
        ProtectedPrefsStore.consumeProcessTamperFlag()
        prefs().edit().clear().commit()
    }

    @After
    fun tearDown() {
        AlarmSiren.install(null)
        ProtectedPrefsStore.consumeProcessTamperFlag()
        prefs().edit().clear().commit()
    }

    @Test
    fun alarmWithoutAlarmScreen_startsSirenAndVibration() {
        // Notifications are off and full-screen intent access is missing in this build.
        shadowOf(context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
            .setNotificationsEnabled(false)
        val repository = arm()
        AlarmSiren.install(siren)

        val controller = Robolectric.buildService(WatchdogService::class.java).create()
        try {
            controller.get().onBreachDetected(breach())

            waitUntil(5_000) { siren.isRunning }
            assertTrue("the alarm starts the siren", siren.isRunning)
            assertEquals("exactly one siren start", 1, soundStarts.get())
            assertEquals("exactly one vibration start", 1, vibrationStarts.get())
            assertEquals(SecurityState.ALARM_ACTIVE, repository.getSecurityState())
        } finally {
            controller.destroyAndWait()
        }
    }

    @Test
    fun storedDisarm_stopsSirenAndVibration() {
        val (controller, repository) = startSounding()
        try {
            repository.setStateAndDeadline(SecurityState.ARMED_COMPLIANT, 0L)
            repository.clearPendingAlarm()

            waitUntil(5_000) { !siren.isRunning }
            assertFalse("the siren stops on a stored disarm", siren.isRunning)
            assertEquals(1, soundStops.get())
            assertEquals(1, vibrationStops.get())
        } finally {
            controller.destroyAndWait()
        }
    }

    @Test
    fun storedAcknowledgement_stopsSirenAndVibration() {
        val (controller, repository) = startSounding()
        try {
            repository.clearPendingAlarm()

            waitUntil(5_000) { !siren.isRunning }
            assertFalse("the siren stops when the alarm is acknowledged", siren.isRunning)
            assertEquals(1, soundStops.get())
            assertEquals(1, vibrationStops.get())
        } finally {
            controller.destroyAndWait()
        }
    }

    @Test
    fun stateWiping_stopsSirenAndVibration() {
        val (controller, repository) = startSounding()
        try {
            repository.setSecurityState(SecurityState.WIPING)

            waitUntil(5_000) { !siren.isRunning }
            assertFalse("the siren stops when the state reaches WIPING", siren.isRunning)
            assertEquals(1, soundStops.get())
            assertEquals(1, vibrationStops.get())
        } finally {
            controller.destroyAndWait()
        }
    }

    /** Arms the stored watchdog, starts the service and raises an alarm until the fake siren runs. */
    private fun startSounding(): Pair<ServiceController<WatchdogService>, SecurityStateRepository> {
        val repository = arm()
        AlarmSiren.install(siren)
        val controller = Robolectric.buildService(WatchdogService::class.java).create()
        controller.get().onBreachDetected(breach())
        waitUntil(5_000) { siren.isRunning }
        assertEquals(1, soundStarts.get())
        assertEquals(1, vibrationStarts.get())
        return controller to repository
    }

    private fun arm(): SecurityStateRepository {
        val repository = SecurityStateRepository(prefs())
        repository.savePin(
            byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6),
            PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM
        )
        val config = repository.saveConfig(
            AppConfig(
                isEnabled = true,
                dryRunMode = true,
                wipeThreshold = 3,
                deviceProtectionAlarmEnabled = false,
                // The unit test build has no readable signature; keep the boot self-defense
                // check from wiping or alarming so the breach under test is the one alarm.
                selfTamperTier = ResponseTier.LOG_ONLY
            )
        )
        assertTrue("test arms the watchdog", config.isEnabled)
        repository.resetStreak()
        repository.setSecurityState(SecurityState.ARMED_COMPLIANT)
        return repository
    }

    private fun breach(): BreachEvent = BreachEvent(
        id = UUID.randomUUID().toString(),
        timestamp = System.currentTimeMillis(),
        violationType = ViolationType.BLUETOOTH_ACTIVITY,
        tier = ResponseTier.ALARM_STREAK,
        weight = 1
    )

    private fun prefs() = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)

    private fun waitUntil(timeoutMillis: Long, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return
            Thread.sleep(50)
        }
        assertTrue("condition not met within ${timeoutMillis}ms", condition())
    }
}
