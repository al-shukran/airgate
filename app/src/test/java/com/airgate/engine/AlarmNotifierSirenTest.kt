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

import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.ViolationType
import com.airgate.service.AlarmSiren
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Every alarm (breach, countdown and wipe failure) starts the process siren and vibration
 * even when its notification is unavailable and the alarm activity launch is blocked.
 */
class AlarmNotifierSirenTest {

    private val startSounds = AtomicInteger(0)
    private val stopSounds = AtomicInteger(0)
    private val startVibrations = AtomicInteger(0)
    private val stopVibrations = AtomicInteger(0)

    private val siren = AlarmSiren(
        startSound = { startSounds.incrementAndGet() },
        stopSound = { stopSounds.incrementAndGet() },
        startVibration = { startVibrations.incrementAndGet() },
        stopVibration = { stopVibrations.incrementAndGet() }
    )

    @Before
    fun installSiren() {
        AlarmSiren.install(siren)
    }

    @After
    fun removeSiren() {
        AlarmSiren.install(null)
    }

    @Test
    fun breachAlarmWithoutAnyAlarmSurface_startsSirenAndVibrationOnce() {
        val notifier = notifierWithNoAlarmSurface()

        notifier.launch(event())

        assertTrue("the siren runs", siren.isRunning)
        assertEquals(1, startSounds.get())
        assertEquals(1, startVibrations.get())

        // A second alarm while it runs does not start another player.
        notifier.launch(event())
        assertEquals(1, startSounds.get())
        assertEquals(1, startVibrations.get())
    }

    @Test
    fun countdownAlarmWithoutAnyAlarmSurface_startsSirenAndVibration() {
        notifierWithNoAlarmSurface().launchCountdown()

        assertTrue("the siren runs", siren.isRunning)
        assertEquals(1, startSounds.get())
        assertEquals(1, startVibrations.get())
    }

    @Test
    fun wipeFailureAlarmWithoutAnyAlarmSurface_startsSirenAndVibration() {
        notifierWithNoAlarmSurface().launchWipeFailure()

        assertTrue("the siren runs", siren.isRunning)
        assertEquals(1, startSounds.get())
        assertEquals(1, startVibrations.get())
    }

    private fun notifierWithNoAlarmSurface(): AlarmNotifier = AlarmNotifier(
        context = android.content.ContextWrapper(null),
        notificationsAllowed = { false },
        postNotification = { _, _, _, _ -> throw IllegalStateException("notifications unavailable") },
        launchActivity = { _, _, _ -> throw IllegalStateException("Background activity launch blocked") },
        logWarning = {},
        logError = { _, _ -> }
    )

    private fun event(): BreachEvent = BreachEvent(
        id = UUID.randomUUID().toString(),
        timestamp = System.currentTimeMillis(),
        violationType = ViolationType.VALIDATED_NETWORK,
        tier = ResponseTier.ALARM,
        weight = 1
    )
}
