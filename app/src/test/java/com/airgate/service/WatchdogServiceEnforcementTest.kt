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

import android.app.Notification
import android.content.Context
import android.content.pm.PackageManager
import android.nfc.NfcAdapter
import android.provider.Settings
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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Pins the [WatchdogService] enforcement threading contract: breaches and other
 * enforcement work are enqueued onto the service's dedicated worker thread and
 * run there — never inline on the calling (main) thread — and [onBreachDetected]
 * returns before the enforcement it enqueues has applied.
 */
@RunWith(AndroidJUnit4::class)
class WatchdogServiceEnforcementTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun foregroundNotification_claimsNeitherMonitoringNorOffline() {
        val controller = Robolectric.buildService(WatchdogService::class.java).create()
        try {
            val text = shadowOf(controller.get()).lastForegroundNotification
                .extras.getCharSequence(Notification.EXTRA_TEXT).toString()
            assertEquals("Open Airgate to see the protection status", text)
        } finally {
            controller.destroyAndWait()
        }
    }

    /** The countdown service before the first unlock stops only while this is true. */
    @Test
    fun isRunning_isTrueFromTheStartOfTheServiceUntilItIsDestroyed() {
        WatchdogService.isRunning = false
        val controller = Robolectric.buildService(WatchdogService::class.java).create()
        try {
            controller.startCommand(0, 1)
            assertTrue("set once the audit loop runs", WatchdogService.isRunning)
        } finally {
            controller.destroyAndWait()
        }
        assertFalse("cleared when the service is destroyed", WatchdogService.isRunning)
    }

    @Test
    fun destroyAndWait_returnsOnlyAfterTheWorkOfTheServiceEnded() {
        val controller = Robolectric.buildService(WatchdogService::class.java).create().startCommand(0, 1)
        val done = java.util.concurrent.atomic.AtomicBoolean(false)
        controller.get().enqueueEnforcement(Runnable {
            Thread.sleep(500)
            done.set(true)
        })

        controller.destroyAndWait()

        assertTrue("the enqueued work ended before the test does", done.get())
    }

    @Test
    fun enqueueEnforcement_runsOnTheDedicatedWorkerAndNeverInline() {
        val controller = Robolectric.buildService(WatchdogService::class.java).create()
        val service = controller.get()
        try {
            val workerNames = CopyOnWriteArrayList<String>()
            val started = CountDownLatch(1)
            val release = CountDownLatch(1)

            service.enqueueEnforcement(Runnable {
                workerNames.add(Thread.currentThread().name)
                started.countDown()
                // Block so the task is observably still running after enqueue returns.
                release.await(5, TimeUnit.SECONDS)
            })

            assertTrue("the enforcement task must start on the worker", started.await(3, TimeUnit.SECONDS))
            assertEquals(1, workerNames.size)
            assertTrue(
                "enforcement must run on the dedicated worker, never inline (it ran on ${workerNames[0]})",
                workerNames[0] != Thread.currentThread().name
            )
            assertEquals("watchdog-enforcement", workerNames[0])
            release.countDown()
        } finally {
            controller.destroyAndWait()
        }
    }

    @Test
    fun onBreachDetected_enqueuesEnforcement_whichIsDeferredBehindBusyWork() {
        // Arm the watchdog over the same prefs the service's repository reads so
        // the enqueued breach is enforced against the armed config. The
        // device-protection alarm is left OFF so the boot self-defense audit's
        // DO-status/signature findings stay suppressed and cannot disturb the
        // expected escalation of the breach under test.
        val prefs = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        // A tamper latch left by an earlier test class would wipe here.
        ProtectedPrefsStore.consumeProcessTamperFlag()
        val repo = SecurityStateRepository(prefs)
        repo.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        val config = repo.saveConfig(
            AppConfig(
                isEnabled = true,
                dryRunMode = true,
                wipeThreshold = 3,
                deviceProtectionAlarmEnabled = false
            )
        )
        assertTrue("test must arm the watchdog", config.isEnabled)
        repo.resetStreak()
        repo.setSecurityState(SecurityState.ARMED_COMPLIANT)

        val controller = Robolectric.buildService(WatchdogService::class.java).create()
        val service = controller.get()
        try {
            // Occupy the enforcement worker so any enforcement enqueued afterwards
            // is necessarily deferred behind it.
            val release = CountDownLatch(1)
            service.enqueueEnforcement(Runnable { release.await(5, TimeUnit.SECONDS) })

            service.onBreachDetected(
                BreachEvent(
                    id = UUID.randomUUID().toString(),
                    timestamp = System.currentTimeMillis(),
                    violationType = ViolationType.BLUETOOTH_ACTIVITY,
                    tier = ResponseTier.ALARM_STREAK,
                    weight = 1
                )
            )

            // onBreachDetected returned, but its enforcement cannot have applied:
            // the worker is blocked by the task above and the breach's enforcement
            // is queued behind it. (An inline implementation would already have
            // scored the breach here.)
            assertEquals(0, repo.getStreak())

            // Free the worker; the queued enforcement now applies on it.
            release.countDown()
            // The state is not checked: under Robolectric a dry-run wipe can run in
            // this service alongside the breach, and an executed wipe stays final.
            waitUntil(5_000) { repo.getStreak() == 1 }
        } finally {
            controller.destroyAndWait()
        }
    }

    @Test
    fun updatedInstall_withNfcOn_isAlarmedWithoutAPointAtTheFirstStart() {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_NFC, true)
        Settings.Global.putInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 1)
        val info = shadowOf(context.packageManager).getInternalMutablePackageInfo(context.packageName)
        info.firstInstallTime = 1_000L
        info.lastUpdateTime = 2_000L
        shadowOf(NfcAdapter.getDefaultAdapter(context)).setEnabled(true)
        context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        val repo = SecurityStateRepository(
            context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE), updatedInstallProvider = { true }
        )
        repo.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        // The test build is unsigned: at the default self-tamper tier the signature
        // check at the start would run a dry-run wipe, which ends all alarms.
        val config = AppConfig(isEnabled = true, dryRunMode = true, selfTamperTier = ResponseTier.ALARM)
        assertEquals(config, repo.saveConfig(config))

        val controller = Robolectric.buildService(WatchdogService::class.java).create().startCommand(0, 1)
        try {
            waitUntil(10_000) { repo.getVtCount(ViolationType.NFC_ENABLED) > 0 }
        } finally {
            controller.destroyAndWait()
        }

        assertEquals(1, repo.getVtCount(ViolationType.NFC_ENABLED))
        assertTrue("the alarm ended the exemption", repo.isExemptAfterUpdate(ViolationType.NFC_ENABLED) == true)
        // Only this group: the test device's SIM state can score in another one.
        assertTrue("the Wireless point was spent", repo.claimScoringGroupPoint(ViolationType.NFC_ENABLED))
    }

    private fun waitUntil(timeoutMillis: Long, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return
            Thread.sleep(50)
        }
        assertTrue("condition not met within ${timeoutMillis}ms", condition())
    }
}
