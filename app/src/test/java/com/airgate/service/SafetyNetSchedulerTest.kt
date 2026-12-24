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
import android.os.Looper
import android.os.SystemClock
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.receiver.SafetyNetReceiver
import com.airgate.receiver.ScheduleExactAlarmReceiver
import com.airgate.testutil.awaitBackgroundWork
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.drainProtectedWrites
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows
import org.robolectric.shadows.ShadowSystemClock
import java.time.Duration
import java.util.concurrent.Executors

/**
 * Unit tests for [SafetyNetScheduler] that exercise the actual production code
 * against Robolectric's AlarmManager and PendingIntent registry.
 */
@RunWith(AndroidJUnit4::class)
class SafetyNetSchedulerTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext<Context>()

    private lateinit var prefs: android.content.SharedPreferences

    private val alarms
        get() = Shadows.shadowOf(context.getSystemService(Context.ALARM_SERVICE) as AlarmManager).scheduledAlarms

    @Before
    fun setUp() {
        prefs = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        SafetyNetScheduler.cancel(context)
    }

    @After
    fun tearDown() {
        SafetyNetScheduler.cancel(context)
        prefs.edit().clear().commit()
    }

    private fun arm(enabled: Boolean = true, intervalMinutes: Int = 5) {
        val repo = SecurityStateRepository(prefs)
        repo.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repo.saveConfig(AppConfig(isEnabled = enabled, safetyNetIntervalMinutes = intervalMinutes))
    }

    private fun registeredPendingIntent(): PendingIntent? = PendingIntent.getBroadcast(
        context, 4001,
        Intent(context, SafetyNetReceiver::class.java).setAction(SafetyNetReceiver.ACTION),
        PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE
    )

    // --- a pause stops the audit only once it is stored ---

    @Test
    fun disarm_whileTheStoredSettingsAreArmed_keepsTheAlarm() {
        arm()
        SafetyNetScheduler.schedule(context)

        WatchdogDisarm.disarm(context)
        drainProtectedWrites()

        assertEquals(1, alarms.size)
    }

    @Test
    fun disarm_afterAStoredPause_cancelsTheAlarm() {
        arm()
        SafetyNetScheduler.schedule(context)
        val paused = SecurityStateRepository(prefs).saveConfig(AppConfig(isEnabled = false), armedPinVerified = true)
        assertEquals(false, paused.isEnabled)

        WatchdogDisarm.disarm(context)
        drainProtectedWrites()

        assertEquals(0, alarms.size)
    }

    // --- a service start never postpones the next audit ---

    @Test
    fun schedule_setsAlarm() {
        arm()

        SafetyNetScheduler.schedule(context)

        assertEquals("exactly one alarm must be scheduled", 1, alarms.size)
    }

    @Test
    fun schedule_repeatsDoNotResetTimer() {
        arm()
        SafetyNetScheduler.schedule(context)
        val firstTriggerAt = alarms[0].triggerAtTime

        // Service restarts a minute later.
        ShadowSystemClock.advanceBy(Duration.ofMinutes(1))
        SafetyNetScheduler.schedule(context)
        SafetyNetScheduler.schedule(context)

        assertEquals("only one alarm must be scheduled across repeated calls", 1, alarms.size)
        assertEquals("trigger time must not change on repeated schedule", firstTriggerAt, alarms[0].triggerAtTime)
    }

    @Test
    fun serviceStart_setsTheAlarmThatARevocationDeleted() {
        arm()
        SafetyNetScheduler.schedule(context)
        val triggerAt = alarms[0].triggerAtTime
        // Revoking "Alarms & reminders" deletes the alarm and restarts the app;
        // the PendingIntent stays registered.
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        alarmManager.cancel(registeredPendingIntent()!!)
        assertNotNull("the PendingIntent outlives its deleted alarm", registeredPendingIntent())
        assertEquals(0, alarms.size)

        // The restarted service starts.
        ShadowSystemClock.advanceBy(Duration.ofSeconds(2))
        SafetyNetScheduler.schedule(context)

        assertEquals("the service start must set the deleted alarm again", 1, alarms.size)
        assertEquals("at the time it was due, not later", triggerAt, alarms[0].triggerAtTime)
    }

    @Test
    fun serviceStart_afterAMissedReArm_setsAnOverdueAlarm() {
        arm()
        SafetyNetScheduler.schedule(context)
        val triggerAt = alarms[0].triggerAtTime
        // The alarm fired, but the process died before the receiver re-armed it.
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        alarmManager.cancel(registeredPendingIntent()!!)
        ShadowSystemClock.advanceBy(Duration.ofMinutes(6))

        SafetyNetScheduler.schedule(context)

        assertEquals(1, alarms.size)
        assertTrue("an overdue audit runs now", alarms[0].triggerAtTime <= SystemClock.elapsedRealtime())
        assertEquals(triggerAt, alarms[0].triggerAtTime)
    }

    // --- config gate ---

    @Test
    fun schedule_noOpWhenDisabled() {
        arm(enabled = false)

        SafetyNetScheduler.schedule(context)

        assertEquals("no alarm must be scheduled when disabled", 0, alarms.size)
    }

    @Test
    fun schedule_enforcesMinimumInterval() {
        arm(intervalMinutes = 0)

        val before = SystemClock.elapsedRealtime()
        SafetyNetScheduler.schedule(context)
        val after = SystemClock.elapsedRealtime()

        assertEquals(1, alarms.size)
        // Elapsed realtime: a wall-clock change must not move the safety net.
        assertEquals(AlarmManager.ELAPSED_REALTIME_WAKEUP, alarms[0].type)
        val triggerAt = alarms[0].triggerAtTime
        assertTrue(
            "trigger must be at least 30s (MIN_INTERVAL_MS) from now",
            triggerAt >= before + 30_000L && triggerAt <= after + 30_000L + 1_000L
        )
    }

    @Test
    fun schedule_usesConfiguredInterval() {
        arm(intervalMinutes = 15)

        val before = SystemClock.elapsedRealtime()
        SafetyNetScheduler.schedule(context)
        val after = SystemClock.elapsedRealtime()

        assertEquals(1, alarms.size)
        // Elapsed realtime: a wall-clock change must not move the safety net.
        assertEquals(AlarmManager.ELAPSED_REALTIME_WAKEUP, alarms[0].type)
        val triggerAt = alarms[0].triggerAtTime
        assertTrue(
            "trigger must be ~15 minutes from now",
            triggerAt >= before + 15 * 60_000L && triggerAt <= after + 15 * 60_000L + 1_000L
        )
    }

    // --- cancel ---

    @Test
    fun cancel_removesAlarm() {
        arm()
        SafetyNetScheduler.schedule(context)
        assertEquals(1, alarms.size)

        SafetyNetScheduler.cancel(context)

        assertEquals("alarm must be removed after cancel", 0, alarms.size)
    }

    @Test
    fun schedule_afterCancel_startsAFullInterval() {
        arm()
        SafetyNetScheduler.schedule(context)
        SafetyNetScheduler.cancel(context)
        assertEquals(0, alarms.size)

        ShadowSystemClock.advanceBy(Duration.ofMinutes(10))
        SafetyNetScheduler.schedule(context)

        assertEquals("alarm must be resumable after cancel", 1, alarms.size)
        assertEquals(
            "a cancelled due time is forgotten",
            SystemClock.elapsedRealtime() + 5 * 60_000L, alarms[0].triggerAtTime
        )
    }

    // --- receiver re-arm path ---

    @Test
    fun rearm_setsTheNextAlarmOneIntervalFromNow() {
        arm()
        SafetyNetScheduler.schedule(context)
        ShadowSystemClock.advanceBy(Duration.ofMinutes(5))

        SafetyNetScheduler.schedule(context, rearm = true)

        assertEquals("the receiver's re-arm must set the next alarm", 1, alarms.size)
        assertEquals(SystemClock.elapsedRealtime() + 5 * 60_000L, alarms[0].triggerAtTime)
    }

    @Test
    fun receiver_setsTheNextAlarmWhileTheFiredPendingIntentIsStillRegistered() {
        arm()
        SafetyNetScheduler.schedule(context)
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        // The alarm fired: AlarmManager no longer holds it, its PendingIntent stays.
        alarmManager.cancel(registeredPendingIntent()!!)

        context.sendBroadcast(Intent(context, SafetyNetReceiver::class.java).setAction(SafetyNetReceiver.ACTION))
        Shadows.shadowOf(Looper.getMainLooper()).idle()

        // The receiver works on its own thread.
        awaitBackgroundWork()
        assertEquals("the receiver must set the next alarm", 1, alarms.size)
    }

    @Test
    fun awaitBackgroundWork_returnsOnlyAfterTheAuditOfTheReceiverEnded() {
        arm()
        val executor = Executors.newSingleThreadExecutor()
        val original = SafetyNetReceiver.managerFactory
        SafetyNetReceiver.managerFactory = {
            Thread.sleep(500)
            DhizukuManager(it, transactionExecutor = executor)
        }
        try {
            context.sendBroadcast(Intent(context, SafetyNetReceiver::class.java).setAction(SafetyNetReceiver.ACTION))
            Shadows.shadowOf(Looper.getMainLooper()).idle()

            awaitBackgroundWork()

            // The audit closes its manager last.
            assertTrue("the audit still runs", executor.isShutdown)
        } finally {
            SafetyNetReceiver.managerFactory = original
        }
    }

    @Test
    fun exactAlarmRegrant_setsTheAlarmThatTheRevocationDeleted() {
        arm()
        SafetyNetScheduler.schedule(context)
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        alarmManager.cancel(registeredPendingIntent()!!)
        val receiver = object : ScheduleExactAlarmReceiver() {
            override fun startWatchdog(context: Context) {}
        }

        receiver.onReceive(context, Intent(AlarmManager.ACTION_SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED))

        assertEquals("the re-grant must set the safety-net alarm again", 1, alarms.size)
    }

    @Test
    fun exactAlarmRegrant_doesNotPostponeTheNextAudit() {
        arm()
        SafetyNetScheduler.schedule(context)
        val triggerAt = alarms[0].triggerAtTime
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        val receiver = object : ScheduleExactAlarmReceiver() {
            override fun startWatchdog(context: Context) {}
        }

        // Revoke and re-grant "Alarms & reminders" every two minutes.
        repeat(3) {
            ShadowSystemClock.advanceBy(Duration.ofMinutes(2))
            alarmManager.cancel(registeredPendingIntent()!!)
            receiver.onReceive(context, Intent(AlarmManager.ACTION_SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED))
        }

        assertEquals(1, alarms.size)
        assertEquals("the audit stays due when it was due", triggerAt, alarms[0].triggerAtTime)
    }

    @Test
    fun rearm_isStillGatedOnTheEnabledFlag() {
        arm(enabled = false)

        SafetyNetScheduler.schedule(context, rearm = true)

        assertEquals(0, alarms.size)
    }
}
