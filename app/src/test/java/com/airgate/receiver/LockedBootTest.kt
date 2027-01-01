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
 */package com.airgate.receiver

import android.app.AlarmManager
import android.app.Application
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.SharedPreferences
import android.os.SystemClock
import android.os.UserManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.SecurityState
import com.airgate.engine.GraceWipeScheduler
import com.airgate.engine.LockedCountdown
import com.airgate.service.LockedCountdownService
import com.airgate.service.WatchdogService
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.destroyAndWait
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.shadows.ShadowAlarmManager

/**
 * A wipe countdown running when the phone restarts keeps running before the
 * first unlock: the locked boot sets its exact alarm again for the time left,
 * from the device-protected record alone, and an alarm firing while still
 * locked runs the wipe once the deadline has passed. A countdown with time
 * left is never wiped early, and a disarm after the unlock drops the record.
 */
@RunWith(AndroidJUnit4::class)
class LockedBootTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Application
        get() = ApplicationProvider.getApplicationContext()

    private val alarms get() = shadowOf(context.getSystemService(AlarmManager::class.java))

    private val wipes = mutableListOf<com.airgate.domain.model.AppConfig>()
    private var wipeResult = com.airgate.domain.model.WipeResult.REJECTED
    private var watchdog: ServiceController<WatchdogService>? = null

    @Before
    fun setUp() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true)
        LockedCountdown.background = Runnable::run
        LockedCountdown.wipeFactory = { { config -> wipes += config; wipeResult } }
        WatchdogService.isRunning = false
    }

    @After
    fun tearDown() {
        watchdog?.destroyAndWait()
        watchdog = null
        WatchdogService.isRunning = false
        LockedCountdown.background = { Thread(it, LockedCountdown.THREAD_NAME).start() }
        LockedCountdown.wipeFactory = { context ->
            { config ->
                com.airgate.dhizuku.DhizukuManager(context).use {
                    com.airgate.policy.WipeController(context, it).executeWipe(config)
                }
            }
        }
        setUnlocked(true)
    }

    private fun setUnlocked(unlocked: Boolean) {
        shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(unlocked)
    }

    /** Starts a countdown the way the engine does, while the phone is unlocked. */
    private fun startCountdown(graceMs: Long, live: Boolean = true): SecurityStateRepository {
        val repository = SecurityStateRepository(context)
        repository.setCountdownLive(live)
        repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)
        repository.setWipeDeadline(repository.getMonotonicNow() + graceMs)
        return repository
    }

    /** A restart deletes every alarm, and the phone comes back locked. */
    private fun restartLocked() {
        GraceWipeScheduler(context).cancel()
        assertTrue(alarms.scheduledAlarms.isEmpty())
        setUnlocked(false)
    }

    private fun lockedBoot(target: Context = context) {
        BootReceiver().onReceive(target, Intent(Intent.ACTION_LOCKED_BOOT_COMPLETED))
        assertEquals(
            WatchdogService::class.java.name,
            shadowOf(context).nextStartedService?.component?.className
        )
        watchdog = Robolectric.buildService(WatchdogService::class.java).create().startCommand(0, 1)
    }

    private fun graceWipeAlarm() = alarms.scheduledAlarms.single {
        shadowOf(it.operation).savedIntent.component?.className == GraceWipeReceiver::class.java.name
    }

    @Test
    fun aCountdownWithTimeLeft_isSetAgainForTheTimeLeftBeforeTheFirstUnlock() {
        startCountdown(graceMs = 120_000L)
        SystemClock.sleep(30_000L)
        restartLocked()

        lockedBoot()

        val remaining = graceWipeAlarm().triggerAtTime - SystemClock.elapsedRealtime()
        assertTrue("re-armed for the time left, was $remaining ms", remaining in 89_000L..90_000L)
        assertTrue("no wipe while time is left", wipes.isEmpty())
        assertEquals(
            "the watchdog starts at locked boot; only the countdown's clock is saved by LockedCountdownService",
            LockedCountdownService::class.java.name,
            shadowOf(context).nextStartedService?.component?.className
        )
        assertNull(shadowOf(context).nextStartedService)
    }

    @Test
    fun theLockedPath_readsNoCredentialEncryptedStorage() {
        startCountdown(graceMs = 120_000L)
        restartLocked()
        // Credential-encrypted storage cannot be read before the first unlock: only the
        // device-protected countdown record is left for the locked boot path.
        val secure = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)
        secure.edit().clear().commit()
        val locked = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = this
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences =
                throw IllegalStateException("credential-encrypted storage is locked")
        }

        lockedBoot(locked)

        graceWipeAlarm()
        assertTrue("the locked boot path does not touch credential-encrypted storage", secure.all.isEmpty())
    }

    @Test
    fun aDeadlinePassedWhileLocked_runsTheRealWipe() {
        startCountdown(graceMs = 60_000L)
        restartLocked()
        lockedBoot()
        SystemClock.sleep(60_000L)
        wipeResult = com.airgate.domain.model.WipeResult.ACCEPTED

        val alarm = graceWipeAlarm()
        GraceWipeReceiver().onReceive(context, Intent(GraceWipeReceiver.ACTION))
        Thread.getAllStackTraces().keys.filter { it.name == GraceWipeReceiver.THREAD_NAME }.forEach { it.join(10_000) }

        assertTrue(alarm.triggerAtTime <= SystemClock.elapsedRealtime())
        assertEquals(1, wipes.size)
        assertEquals(false, wipes.single().dryRunMode)
    }

    @Test
    fun aSimulatedCountdown_runsNothingBeforeTheFirstUnlock() {
        startCountdown(graceMs = 1_000L, live = false)
        SystemClock.sleep(5_000L)
        restartLocked()

        lockedBoot()

        assertTrue(wipes.isEmpty())
        assertTrue(alarms.scheduledAlarms.isEmpty())
    }

    @Test
    fun aRefusedWipe_isTriedAgainWhileLocked() {
        startCountdown(graceMs = 1_000L)
        SystemClock.sleep(5_000L)
        restartLocked()

        lockedBoot()

        assertEquals(1, wipes.size)
        val retryIn = graceWipeAlarm().triggerAtTime - SystemClock.elapsedRealtime()
        assertEquals(LockedCountdown.RETRY_MS, retryIn)
    }

    @Test
    fun aDisarmAfterTheUnlock_leavesNothingForTheNextLockedBoot() {
        val repository = startCountdown(graceMs = 120_000L)
        com.airgate.dhizuku.DhizukuManager(context).use {
            com.airgate.engine.ThreatEngine(context, repository, it).cancelPendingWipe()
        }
        restartLocked()

        lockedBoot()

        assertTrue(alarms.scheduledAlarms.isEmpty())
        assertTrue(wipes.isEmpty())
    }

    @Test
    fun aStateLeftWithoutTheDisarm_alsoDropsTheRecord() {
        val repository = startCountdown(graceMs = 1_000L)
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        SystemClock.sleep(5_000L)
        restartLocked()

        lockedBoot()

        assertTrue(alarms.scheduledAlarms.isEmpty())
        assertTrue(wipes.isEmpty())
    }

    @Test
    fun anUnlockedBoot_startsTheWatchdogAsBefore() {
        BootReceiver().onReceive(context, Intent(Intent.ACTION_LOCKED_BOOT_COMPLETED))

        assertEquals(
            com.airgate.service.WatchdogService::class.java.name,
            shadowOf(context).nextStartedService?.component?.className
        )
    }
}
