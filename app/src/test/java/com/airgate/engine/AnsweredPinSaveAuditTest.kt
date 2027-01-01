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
import android.content.SharedPreferences
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.data.repository.StoredPin
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.SecurityState
import com.airgate.service.PostureAudit
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.drainProtectedWrites
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A read of an answered lost PIN held across the successful save of the new PIN
 * runs through the audit path: the read verifies the new PIN, so no second
 * response starts.
 */
@RunWith(AndroidJUnit4::class)
class AnsweredPinSaveAuditTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private var elapsed = 5_000L
    private var responses = 0

    private val disk = InMemorySharedPreferences()
    private val paused = PausedPrefs(disk)
    private lateinit var watchdog: SecurityStateRepository
    private lateinit var app: SecurityStateRepository

    private val dhizuku = DhizukuManager(context, object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { responses++; return true }
    })

    private val notifier = object : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() { responses++ }
        override fun launchWipeFailure() {}
    }

    private val scheduler = object : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
        override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
        override fun cancel() {}
    }

    /** The watchdog's preferences wrapper, holding a read of the PIN at a chosen point. */
    private class PausedPrefs(private val inner: SharedPreferences) : SharedPreferences by inner {
        @Volatile
        var onGetString: ((String?) -> Unit)? = null

        override fun getString(key: String?, defValue: String?): String? {
            val value = inner.getString(key, defValue)
            onGetString?.invoke(key)
            return value
        }
    }

    @Before
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    private fun open() = SecurityStateRepository(paused, elapsedRealtimeProvider = { elapsed })

    private fun engine(repository: SecurityStateRepository) =
        ThreatEngine(context, repository, dhizuku, alarmNotifier = notifier, graceWipeScheduler = scheduler)

    private fun auditChecks(times: Int = 1) = repeat(times) {
        elapsed += 10_000L
        PostureAudit(context, watchdog, dhizuku, engine(watchdog), expectedSignatureHash = "x").checkTamperOnly()
        drainProtectedWrites()
    }

    @Test
    fun `an answered lost PIN read held across the new PIN save starts no second response`() {
        watchdog = open()
        app = SecurityStateRepository(disk, elapsedRealtimeProvider = { elapsed })
        val manager = PinManager()
        assertTrue(
            app.savePin(
                manager.hashPin("135790", SALT, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM),
                SALT,
                PinManager.DEFAULT_ITERATIONS,
                PinManager.DEFAULT_ALGORITHM
            )
        )
        val config = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 60, wipeThreshold = 1)
        assertEquals(config, app.saveConfig(config, armedPinVerified = true))
        app.setSecurityState(SecurityState.ARMED_COMPLIANT)
        drainProtectedWrites()

        // A lost PIN, its loss answered by one audit check: the record is "answered:lost".
        assertTrue(ProtectedPrefsStore(disk).protectedPutAll(listOf("pin_record" to "lost")))
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        auditChecks()
        assertEquals(1, responses)
        assertEquals(StoredPin.Lost, app.readPin())
        assertTrue(engine(watchdog).cancelPendingWipe())
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        responses = 0

        // The audit's read of the answered lost PIN is held at its raw read of the
        // record while a new PIN is saved.
        val reads = AtomicInteger(0)
        val saved = AtomicBoolean(false)
        val hash = ByteArray(32) { 3 }
        val salt = ByteArray(16) { 4 }
        paused.onGetString = { key ->
            if (key == "pin_record" && reads.incrementAndGet() == 2) {
                var failure: Throwable? = null
                thread {
                    try {
                        saved.set(
                            app.savePin(hash, salt, PinManager.CURRENT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
                        )
                    } catch (t: Throwable) {
                        failure = t
                    }
                }.apply { setUncaughtExceptionHandler { _, e -> failure = e } }.join()
                failure?.let { throw it }
            }
        }
        auditChecks()
        paused.onGetString = null

        assertTrue("the new PIN must be saved during the read", saved.get())
        assertEquals("no second response may start", 0, responses)
        assertFalse("no tamper may be latched", ProtectedPrefsStore.consumeProcessTamperFlag())
        assertTrue(app.readPin() is StoredPin.Usable)
    }

    private companion object {
        val SALT = ByteArray(16) { 2 }
    }
}
