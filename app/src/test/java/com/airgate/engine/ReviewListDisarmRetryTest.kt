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
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.service.PostureAudit
import com.airgate.service.WatchdogDisarm
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** Item 14: a pause whose settings could not be read is retried on a paused audit tick. */
@RunWith(AndroidJUnit4::class)
class ReviewListDisarmRetryTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val prefs = InMemorySharedPreferences()
    private val crypto = FailingReadsCrypto()
    private var wipes = 0

    private val binder = object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { wipes++; return true }
    }

    private fun repository() = SecurityStateRepository(prefs, crypto) { 5_000L }

    private fun engine() = ThreatEngine(
        context, repository(), DhizukuManager(context, binder),
        alarmNotifier = object : AlarmNotifier(context) {
            override fun launch(event: BreachEvent) {}
            override fun launchCountdown() {}
            override fun launchWipeFailure() {}
        },
        graceWipeScheduler = object : GraceWipeScheduler(android.content.ContextWrapper(null), { 0L }) {
            override fun canScheduleExactAlarms() = true
            override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
            override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
            override fun cancel() {}
        }
    )

    @Before
    fun setUp() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    @After
    fun tearDown() {
        WatchdogDisarm.repositoryFactory = { SecurityStateRepository(it) }
        WatchdogDisarm.managerFactory = { DhizukuManager(it) }
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `a pause whose settings could not be read is retried on a paused audit tick`() {
        val paused = AppConfig(isEnabled = false, dryRunMode = true)
        assertEquals(paused, repository().saveConfig(paused, armedPinVerified = true))
        WatchdogDisarm.repositoryFactory = { SecurityStateRepository(prefs, crypto) { 5_000L } }
        val lifted = CountDownLatch(1)
        val manager: (Context) -> DhizukuManager = { DhizukuManager(it, DisarmBinder({ lifted.countDown() })) }
        WatchdogDisarm.managerFactory = manager
        crypto.failDecryptFor += "config_is_enabled"

        WatchdogDisarm.disarm(context, manager)
        drainProtectedWrites()
        assertFalse("nothing is lifted while the settings cannot be read", lifted.await(200, TimeUnit.MILLISECONDS))
        assertTrue("the disarm waits for a retry", WatchdogDisarm.isRetryPending(context))
        crypto.failDecryptFor.clear()

        PostureAudit(
            context,
            repository(),
            DhizukuManager(context, binder),
            engine(),
            expectedSignatureHash = "x"
        ).executeCheck()
        drainProtectedWrites()

        assertTrue("the paused audit tick lifts the blocks", lifted.await(5, TimeUnit.SECONDS))
        assertFalse("the retry is done", WatchdogDisarm.isRetryPending(context))
    }

    private class DisarmBinder(private val onLift: () -> Unit) : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int) = true
        override fun setUninstallBlocked(admin: ComponentName, packageName: String, blocked: Boolean): Boolean {
            if (!blocked) onLift()
            return true
        }
    }
}
