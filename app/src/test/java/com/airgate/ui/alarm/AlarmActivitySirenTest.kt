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

package com.airgate.ui.alarm

import android.content.Context
import android.content.Intent
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.SecurityState
import com.airgate.service.AlarmSiren
import com.airgate.testutil.crypto.AndroidKeyStoreRule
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
import org.robolectric.annotation.GraphicsMode

/**
 * The alarm screen shares the process's one siren: while the service's siren runs the
 * screen starts no second player, and closing the screen stops the shared siren.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AlarmActivitySirenTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext<Context>()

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
    fun alarmScreenWhileServiceSirenRuns_startsNoSecondPlayer_andClosingStopsTheSiren() {
        val repository = SecurityStateRepository(prefs())
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        repository.setPendingAlarm(PendingAlarm("Wireless", "Network connection detected", 1L, false))

        // The service's siren is already sounding.
        AlarmSiren.install(siren)
        siren.start()
        assertEquals(1, startSounds.get())
        assertEquals(1, startVibrations.get())

        val controller = Robolectric.buildActivity(
            AlarmActivity::class.java,
            Intent(context, AlarmActivity::class.java).putExtra("breach_category", "Wireless")
        ).setup()
        try {
            assertTrue("the service's siren keeps running", siren.isRunning)
            assertEquals("the alarm screen starts no second sound player", 1, startSounds.get())
            assertEquals("the alarm screen starts no second vibration", 1, startVibrations.get())
        } finally {
            controller.pause().stop().destroy()
        }

        assertFalse("closing the alarm screen stops the shared siren", siren.isRunning)
        assertEquals(1, stopSounds.get())
        assertEquals(1, stopVibrations.get())
    }

    private fun prefs() = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)
}
