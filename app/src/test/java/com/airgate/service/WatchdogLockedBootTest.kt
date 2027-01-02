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
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.os.UserManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.repository.LockedBootCountdown
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.WipeResult
import com.airgate.engine.GraceWipeScheduler
import com.airgate.engine.LockedCountdown
import com.airgate.policy.WipeController
import com.airgate.receiver.GraceWipeReceiver
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.destroyAndWait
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
import org.robolectric.shadows.ShadowAlarmManager

/**
 * The watchdog service runs before the first unlock after a restart and takes up
 * a countdown that was running at the restart from the device-protected record
 * alone: credential-encrypted storage stays locked. Its alarm is set again for
 * the time left, and a countdown whose deadline has passed runs its wipe at once.
 */
@RunWith(AndroidJUnit4::class)
class WatchdogLockedBootTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Application
        get() = ApplicationProvider.getApplicationContext()

    private val alarms get() = shadowOf(context.getSystemService(AlarmManager::class.java))

    private val wipes = mutableListOf<AppConfig>()
    private var wipeResult = WipeResult.REJECTED
    private var watchdog: ServiceController<WatchdogService>? = null

    @Before
    fun setUp() {
        ShadowAlarmManager.setCanScheduleExactAlarms(true)
        WatchdogService.isRunning = false
        LockedBootCountdown.wakeLock = null
        LockedCountdown.background = Runnable::run
        LockedCountdown.wipeFactory = { { config -> synchronized(wipes) { wipes += config }; wipeResult } }
    }

    @After
    fun tearDown() {
        watchdog?.destroyAndWait()
        watchdog = null
        WatchdogService.isRunning = false
        LockedCountdown.background = { Thread(it, LockedCountdown.THREAD_NAME).start() }
        LockedCountdown.wipeFactory = { context ->
            { config ->
                DhizukuManager(context).use { WipeController(context, it).executeWipe(config) }
            }
        }
        setUnlocked(true)
        context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun setUnlocked(unlocked: Boolean) {
        shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(unlocked)
    }

    /** Starts a countdown the way the engine does, while the phone is unlocked. */
    private fun startCountdown(graceMs: Long, includeFrp: Boolean = false) {
        val repository = SecurityStateRepository(context)
        if (includeFrp) {
            assertEquals(
                true,
                repository.saveConfig(AppConfig(includeFRPData = true), armedPinVerified = true).includeFRPData
            )
        }
        repository.setCountdownLive(true)
        repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)
        repository.setWipeDeadline(repository.getMonotonicNow() + graceMs)
    }

    /** A restart deletes every alarm; the phone comes back locked and credential-encrypted storage is unreadable. */
    private fun restartLocked() {
        GraceWipeScheduler(context).cancel()
        assertTrue(alarms.scheduledAlarms.isEmpty())
        context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        setUnlocked(false)
    }

    /** The watchdog service as the boot receiver starts it at LOCKED_BOOT_COMPLETED, before the first unlock. */
    private fun startLockedWatchdog() {
        watchdog = Robolectric.buildService(WatchdogService::class.java).create().startCommand(0, 1)
    }

    private fun graceWipeAlarm() = alarms.scheduledAlarms.single {
        shadowOf(it.operation).savedIntent.component?.className == GraceWipeReceiver::class.java.name
    }

    private fun credentialStorageUntouched() =
        context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE).all.isEmpty()

    @Test
    fun aCountdownWithTimeLeft_isTakenUpBeforeTheFirstUnlockAndFiresAtItsDeadline() {
        startCountdown(graceMs = 120_000L)
        SystemClock.sleep(30_000L)
        restartLocked()
        wipeResult = WipeResult.ACCEPTED

        startLockedWatchdog()

        assertFalse("the full watchdog does not run before the first unlock", WatchdogService.isRunning)
        val remaining = graceWipeAlarm().triggerAtTime - SystemClock.elapsedRealtime()
        assertTrue("armed for the time left, was $remaining ms", remaining in 89_000L..90_000L)
        assertTrue("no wipe while time is left", wipes.isEmpty())
        assertEquals(
            "the countdown's clock is saved before the first unlock",
            LockedCountdownService::class.java.name,
            shadowOf(context).nextStartedService?.component?.className
        )
        assertTrue("the locked path does not touch credential-encrypted storage", credentialStorageUntouched())

        SystemClock.sleep(90_000L)
        GraceWipeReceiver().onReceive(context, Intent(GraceWipeReceiver.ACTION))
        Thread.getAllStackTraces().keys.filter { it.name == GraceWipeReceiver.THREAD_NAME }.forEach { it.join(10_000) }

        assertEquals(1, wipes.size)
        assertEquals(false, wipes.single().dryRunMode)
    }

    @Test
    fun aCountdownWhoseDeadlinePassedAtTheReboot_runsTheWipeAtOnceBeforeTheFirstUnlock() {
        startCountdown(graceMs = 1_000L, includeFrp = true)
        SystemClock.sleep(5_000L)
        restartLocked()
        wipeResult = WipeResult.ACCEPTED

        startLockedWatchdog()

        assertEquals(1, wipes.size)
        assertEquals(false, wipes.single().dryRunMode)
        assertEquals(true, wipes.single().includeFRPData)
        assertTrue(alarms.scheduledAlarms.isEmpty())
        assertTrue("the locked path does not touch credential-encrypted storage", credentialStorageUntouched())
    }
}
