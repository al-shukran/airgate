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

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.receiver.SafetyNetReceiver
import com.airgate.testutil.ExactAlarmTestAccess
import com.airgate.testutil.FreshStateAnchorRule
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * On-device verification that [SafetyNetScheduler] interacts correctly with the
 * real [android.app.AlarmManager] and [PendingIntent]:
 *
 * - The alarm is scheduled when enabled.
 * - Repeated [SafetyNetScheduler.schedule] calls keep one alarm.
 * - The alarm is removed by [SafetyNetScheduler.cancel].
 * - The alarm persists across simulated service restarts, and a service start
 *   sets it again when it was deleted while its PendingIntent stayed registered.
 *
 * Whether the alarm is pending is read from `dumpsys alarm`: a registered
 * PendingIntent does not mean a pending alarm.
 */
@RunWith(AndroidJUnit4::class)
class SafetyNetSchedulerInstrumentedTest {

    @get:Rule
    val freshStateAnchor = FreshStateAnchorRule()

    private val context: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    private lateinit var prefs: android.content.SharedPreferences

    @Before
    fun setUp() {
        prefs = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        fullyCancelAlarm()
    }

    @After
    fun tearDown() {
        fullyCancelAlarm()
        prefs.edit().clear().commit()
    }

    /**
     * Cancels both the AlarmManager alarm and the lingering PendingIntent.
     * SafetyNetScheduler.cancel() only calls alarmManager.cancel() which removes
     * the scheduled alarm but leaves the PendingIntent registered in the system —
     * PendingIntent.getBroadcast with FLAG_NO_CREATE still finds it. This helper
     * also calls PendingIntent.cancel() to fully clean up between tests.
     */
    private fun fullyCancelAlarm() {
        SafetyNetScheduler.cancel(context)
        pendingIntentSnapshot()?.cancel()
    }

    @Test
    fun schedule_setsAlarmOnRealDevice() {
        armWatchdog()

        assertFalse("alarm must not be pending before schedule", alarmPending())

        SafetyNetScheduler.schedule(context)

        assertTrue("alarm must be pending after schedule", alarmPending())
    }

    @Test
    fun schedule_idempotentOnRealDevice() {
        armWatchdog()

        SafetyNetScheduler.schedule(context)
        assertTrue(alarmPending())
        val piBefore = pendingIntentSnapshot()

        SafetyNetScheduler.schedule(context)
        SafetyNetScheduler.schedule(context)

        val piAfter = pendingIntentSnapshot()
        assertNotNull(piAfter)
        assertEquals(
            "PendingIntent must not change on repeated schedule",
            piBefore.hashCode(), piAfter.hashCode()
        )
    }

    @Test
    fun cancel_removesAlarmOnRealDevice() {
        armWatchdog()

        SafetyNetScheduler.schedule(context)
        assertTrue(alarmPending())

        fullyCancelAlarm()

        assertFalse("alarm must not be pending after cancel", alarmPending())
    }

    @Test
    fun schedule_noOpWhenDisabledOnRealDevice() {
        val repo = SecurityStateRepository(prefs)
        repo.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repo.saveConfig(AppConfig(isEnabled = false, safetyNetIntervalMinutes = 5))

        SafetyNetScheduler.schedule(context)

        assertFalse("alarm must not be pending when disabled", alarmPending())
    }

    @Test
    fun alarmPersistsAcrossServiceRestart() {
        armWatchdog()

        SafetyNetScheduler.schedule(context)
        assertTrue(alarmPending())

        SafetyNetScheduler.schedule(context)
        SafetyNetScheduler.schedule(context)

        assertTrue(
            "alarm must still be pending after simulated service restarts",
            alarmPending()
        )
    }

    @Test
    fun schedule_resumesAfterCancelOnRealDevice() {
        armWatchdog()

        SafetyNetScheduler.schedule(context)
        assertTrue(alarmPending())

        fullyCancelAlarm()
        assertFalse(alarmPending())

        SafetyNetScheduler.schedule(context)
        assertTrue("alarm must be resumable after cancel", alarmPending())
    }

    @Test
    fun serviceStart_setsTheAlarmThatARevocationDeleted() {
        armWatchdog()
        SafetyNetScheduler.schedule(context)
        assertTrue(alarmPending())

        // Revoking "Alarms & reminders" deletes the alarm; the PendingIntent stays registered.
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        alarmManager.cancel(pendingIntentSnapshot()!!)
        assertNotNull(pendingIntentSnapshot())
        assertFalse(alarmPending())

        // The service start that follows the forced restart.
        SafetyNetScheduler.schedule(context)

        assertTrue("the service start must set the deleted alarm again", alarmPending())
    }

    @Test
    fun schedule_usesCorrectPendingIntentParameters() {
        armWatchdog()

        SafetyNetScheduler.schedule(context)

        val intent = Intent(context, SafetyNetReceiver::class.java).apply {
            action = SafetyNetReceiver.ACTION
        }
        val pi = PendingIntent.getBroadcast(
            context, 4001, intent,
            PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE
        )
        assertNotNull("PendingIntent must exist with correct parameters", pi)
    }

    @Test
    fun multipleScheduleCancelCycles() {
        armWatchdog()

        repeat(5) {
            SafetyNetScheduler.schedule(context)
            assertTrue("alarm must be pending after schedule cycle $it", alarmPending())
            fullyCancelAlarm()
            assertFalse("alarm must not be pending after cancel cycle $it", alarmPending())
        }

        SafetyNetScheduler.schedule(context)
        assertTrue("alarm must be pending after final schedule", alarmPending())
    }

    private fun armWatchdog() {
        ExactAlarmTestAccess.grant(context)
        val repo = SecurityStateRepository(prefs)
        repo.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repo.saveConfig(AppConfig(isEnabled = true, safetyNetIntervalMinutes = 5))
    }

    /** Whether AlarmManager holds this app's safety-net alarm, read from `dumpsys alarm`. */
    private fun alarmPending(): Boolean {
        val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand("dumpsys alarm")
        val lines = android.os.ParcelFileDescriptor.AutoCloseInputStream(pfd).bufferedReader().use { it.readLines() }
        val alarm = Regex("""Alarm\{.* \Q${context.packageName}\E\}""")
        return lines.indices.any { i ->
            alarm.containsMatchIn(lines[i]) && lines.getOrNull(i + 1)?.contains(SafetyNetReceiver.ACTION) == true
        }
    }

    private fun pendingIntentSnapshot(): PendingIntent? {
        val intent = Intent(context, SafetyNetReceiver::class.java).apply {
            action = SafetyNetReceiver.ACTION
        }
        return PendingIntent.getBroadcast(
            context, 4001, intent,
            PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE
        )
    }
}
