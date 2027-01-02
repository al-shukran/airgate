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
import android.app.Application
import android.content.Intent
import android.os.Looper
import android.os.SystemClock
import android.os.UserManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.repository.LockedBootCountdown
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.WipeResult
import com.airgate.engine.GraceWipeScheduler
import com.airgate.engine.LockedCountdown
import com.airgate.receiver.BootReceiver
import com.airgate.receiver.GraceWipeReceiver
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.destroyAndWait
import java.time.Duration
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.shadows.ShadowAlarmManager

/**
 * While the phone stays locked after a restart, the time it is on counts toward
 * a running countdown, however often it restarts before the alarm: the boot
 * receiver, the service and the alarm receiver run as in the app, and each
 * simulated restart starts the elapsed clock at 0 under a new boot id.
 */
@RunWith(AndroidJUnit4::class)
class LockedCountdownServiceTest {

    private val context: Application get() = ApplicationProvider.getApplicationContext()
    private val prefs = InMemorySharedPreferences()
    private val wipes = mutableListOf<AppConfig>()
    private var boot = 1
    private var bootStart = 0L
    private var service: ServiceController<LockedCountdownService>? = null
    private var watchdog: ServiceController<WatchdogService>? = null

    private fun countdown() =
        LockedBootCountdown(prefs, { boot }, { SystemClock.elapsedRealtime() - bootStart }) { "boot-$boot" }

    @Before
    fun setUp() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true)
        WatchdogService.isRunning = false
        LockedBootCountdown.wakeLock = null
        shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(false)
        LockedCountdown.background = Runnable::run
        LockedCountdown.countdownFactory = { countdown() }
        LockedCountdown.wipeFactory = { { config -> synchronized(wipes) { wipes += config }; WipeResult.ACCEPTED } }
    }

    @After
    fun tearDown() {
        service?.destroy()
        watchdog?.destroyAndWait()
        watchdog = null
        WatchdogService.isRunning = false
        shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(true)
        LockedCountdown.background = { Thread(it, LockedCountdown.THREAD_NAME).start() }
        LockedCountdown.countdownFactory = { LockedBootCountdown(it) }
        LockedCountdown.wipeFactory = { context ->
            { config ->
                com.airgate.dhizuku.DhizukuManager(context).use {
                    com.airgate.policy.WipeController(context, it).executeWipe(config)
                }
            }
        }
    }

    /** The phone restarts: alarms and services are gone; the locked boot is delivered after [bootMs]. */
    private fun restartLocked(bootMs: Long) {
        service?.destroy()
        service = null
        watchdog?.destroyAndWait()
        watchdog = null
        GraceWipeScheduler(context).cancel()
        boot++
        bootStart = SystemClock.elapsedRealtime()
        SystemClock.sleep(bootMs)
        BootReceiver().onReceive(context, Intent(Intent.ACTION_LOCKED_BOOT_COMPLETED))
        assertEquals(WatchdogService::class.java.name, shadowOf(context).nextStartedService?.component?.className)
        watchdog = Robolectric.buildService(WatchdogService::class.java).create().startCommand(0, 1)
        if (shadowOf(context).nextStartedService?.component?.className == LockedCountdownService::class.java.name) {
            service = Robolectric.buildService(LockedCountdownService::class.java).create().startCommand(0, 1)
        }
    }

    /** The phone stays on and locked for [ms], second by second; returns early once a wipe ran. */
    private fun stayOn(ms: Long): Long {
        var on = 0L
        while (on < ms && synchronized(wipes) { wipes.isEmpty() }) {
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))
            Thread.getAllStackTraces().keys.filter { it.name == GraceWipeReceiver.THREAD_NAME }.forEach { it.join(10_000) }
            on += 1_000L
        }
        return on
    }

    private fun startCountdown(graceMs: Long) =
        countdown().record(wipeDeadline = 1L, remainingMs = graceMs, live = true, includeFrp = false)

    private fun wakeLockHeld() = LockedBootCountdown.wakeLock?.isHeld == true

    @Test
    fun restartsBeforeTheAlarm_delayTheWipeByAtMostTheCheckpointEach() {
        val graceMs = 300_000L
        val bootMs = 20_000L
        startCountdown(graceMs)
        var onMs = 0L
        var restarts = 0

        while (wipes.isEmpty() && restarts < 100) {
            restartLocked(bootMs)
            restarts++
            // 37 s on: the last 7 s are not saved yet when the phone restarts.
            onMs += bootMs + stayOn(37_000L)
        }

        assertEquals(1, wipes.size)
        assertTrue("never early: on for $onMs ms", onMs >= graceMs)
        val bound = graceMs + restarts * LockedBootCountdown.CHECKPOINT_MS
        assertTrue("on for $onMs ms with $restarts restarts, at most $bound ms", onMs <= bound)
    }

    @Test
    fun theAlarmTimeIsSetForTheTimeLeft_afterEachRestart() {
        startCountdown(graceMs = 300_000L)
        restartLocked(bootMs = 20_000L)
        stayOn(40_000L)
        restartLocked(bootMs = 20_000L)

        val alarm = shadowOf(context.getSystemService(AlarmManager::class.java)).scheduledAlarms.single()
        assertEquals("300 s - 60 s - 20 s", 220_000L, alarm.triggerAtTime - SystemClock.elapsedRealtime())
    }

    @Test
    fun theServiceRunsInTheForegroundAndStopsAfterADisarm() {
        startCountdown(graceMs = 300_000L)
        restartLocked(bootMs = 20_000L)
        val running = shadowOf(service!!.get())
        assertNotNull(running.lastForegroundNotification)
        stayOn(30_000L)
        assertFalse(running.isStoppedBySelf)

        countdown().clear()
        stayOn(LockedBootCountdown.CHECKPOINT_MS)

        assertTrue(running.isStoppedBySelf)
    }

    @Test
    fun theServiceStopsOnceTheWatchdogSavesTheClock() {
        startCountdown(graceMs = 300_000L)
        restartLocked(bootMs = 20_000L)
        val running = shadowOf(service!!.get())

        WatchdogService.isRunning = true
        stayOn(LockedBootCountdown.CHECKPOINT_MS)

        assertTrue(running.isStoppedBySelf)
    }

    @Test
    fun theCpuStaysAwakeOnlyWhileACountdownRuns() {
        LockedCountdown.countdownFactory = { LockedBootCountdown(it) }
        val stored = LockedBootCountdown(context)
        stored.record(wipeDeadline = 1L, remainingMs = 90_000L, live = false, includeFrp = false)
        assertTrue("from the start of the countdown", wakeLockHeld())
        restartLocked(bootMs = 0L)

        repeat(8) {
            stayOn(10_000L)
            assertTrue("at ${(it + 1) * 10} s", wakeLockHeld())
        }
        stored.clear()
        stayOn(60_000L)

        assertFalse("released after the countdown ends", wakeLockHeld())
    }
}
