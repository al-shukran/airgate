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

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ResponseTier
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.service.PostureAudit
import com.airgate.service.WatchdogDisarm
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.drainProtectedWrites
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Regression tests for the remaining review-list items in the engine and service paths. */
@RunWith(AndroidJUnit4::class)
class ReviewListEngineFollowUpTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val prefs = InMemorySharedPreferences()
    private val crypto = FailingReadsCrypto()

    private fun repository() = SecurityStateRepository(prefs, crypto) { 5_000L }

    private fun engine(repo: SecurityStateRepository) =
        ThreatEngine(context, repo, DhizukuManager(context, binder), alarmNotifier = notifier, graceWipeScheduler = scheduler)

    private val binder = object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { wipes++; return true }
    }

    private var wipes = 0

    private val notifier = object : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() {}
        override fun launchWipeFailure() {}
    }

    private val scheduler = object : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
        override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
        override fun cancel() {}
    }

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    @After
    fun tearDown() {
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    // --- item 19: a breach whose streak read fails waits for a later check ---

    @Test
    fun `a breach whose streak read fails is kept and wiped at the next check`() {
        val repo = repository()
        assertTrue(
            repo.savePin(
                ByteArray(32) { 1 }, ByteArray(16) { 2 },
                PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM
            )
        )
        val config = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 0, wipeThreshold = 1)
        assertEquals(config, repo.saveConfig(config, armedPinVerified = true))
        repo.setSecurityState(SecurityState.ARMED_COMPLIANT)
        repo.setStreak(0)
        ProtectedPrefsStore.consumeProcessTamperFlag()

        // A repository with no cached score reads the stored one again.
        val fresh = repository()
        crypto.failDecryptFor += "streak"
        engine(fresh).processBreach(BreachEvent("id", 1L, ViolationType.USB_HOST_LINK, ResponseTier.ALARM_STREAK, 1))
        crypto.failDecryptFor.clear()

        assertEquals("the breach waits for a later check", ViolationType.USB_HOST_LINK, fresh.waitingBreach)
        assertEquals(0, wipes)

        engine(fresh).reconcileUnreadCountdown()

        assertEquals("the waiting breach is decided", 1, wipes)
        assertNull(fresh.waitingBreach)
    }

    // --- item 22: WatchdogDisarm lift is not overtaken by a later write ---

    private class DisarmBinder(private val onLift: () -> Unit, private val blockLift: CountDownLatch? = null) : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int) = true
        var entered: CountDownLatch? = null
        override fun setUninstallBlocked(admin: ComponentName, packageName: String, blocked: Boolean): Boolean {
            if (!blocked) {
                entered?.countDown()
                blockLift?.await(10, TimeUnit.SECONDS)
                onLift()
            }
            return true
        }
    }

    @Test
    fun `a later write waits for the lift of the blocks`() {
        val prefs = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)
        val repo = SecurityStateRepository(prefs)
        assertTrue(
            repo.savePin(
                ByteArray(32) { 1 }, ByteArray(16) { 2 },
                PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM
            )
        )
        val armed = AppConfig(isEnabled = true, dryRunMode = true)
        assertEquals(armed, repo.saveConfig(armed, armedPinVerified = true))
        val paused = AppConfig(isEnabled = false, dryRunMode = true)
        assertEquals(paused, repo.saveConfig(paused, armedPinVerified = true))

        val entered = CountDownLatch(1)
        val allow = CountDownLatch(1)
        val order = Collections.synchronizedList(mutableListOf<String>())
        val binder22 = DisarmBinder({ order += "lift" }, allow).also { it.entered = entered }
        WatchdogDisarm.disarm(context) { DhizukuManager(it, binder22) }
        assertTrue(entered.await(5, TimeUnit.SECONDS))

        val written = CountDownLatch(1)
        SecurityStateRepository.writeAsync {
            SecurityStateRepository(prefs).setStreak(4)
            order += "write"
            written.countDown()
        }
        assertFalse("a write must not pass the lift", written.await(1, TimeUnit.SECONDS))
        allow.countDown()
        assertTrue(written.await(5, TimeUnit.SECONDS))
        assertEquals(listOf("lift", "write"), order)
    }

}
