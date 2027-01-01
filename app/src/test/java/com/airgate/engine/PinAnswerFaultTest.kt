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
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.SecurityState
import com.airgate.service.PostureAudit
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import com.airgate.ui.components.AuthPinSubmitDecision
import com.airgate.ui.components.decideAuthPinSubmit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import javax.crypto.spec.SecretKeySpec

/**
 * One Keystore failure around the answer to a PIN loss or a PIN set without the
 * old one does not start a second response after the response is disarmed. See
 * also [PinStatesTest] and [LostPinDisarmTest].
 */
@RunWith(AndroidJUnit4::class)
class PinAnswerFaultTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val keys get() = FakeAndroidKeyStore.Registry.keys
    private var prefs: SharedPreferences = InMemorySharedPreferences()
    private var elapsed = 5_000L

    /** Countdowns started and, with no grace, wipes requested. */
    private var responses = 0

    /** Runs right after a response, before the check goes on. */
    private var onResponse: () -> Unit = {}

    /** The watchdog and the app each open their own repository. */
    private lateinit var watchdog: SecurityStateRepository
    private lateinit var app: SecurityStateRepository

    private val dhizuku = DhizukuManager(context, object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { responses++; onResponse(); return true }
    })

    private val notifier = object : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() { responses++; onResponse() }
        override fun launchWipeFailure() {}
    }

    private val scheduler = object : GraceWipeScheduler(ContextWrapper(null), { 0L }) {
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig) = WipeScheduleResult.EXACT_SCHEDULED
        override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
        override fun cancel() {}
    }

    @Before
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    /** Set before [armed] when stored values fail; the PIN key stays in the Keystore. */
    private var crypto: FailingReadsCrypto? = null

    private fun open() = SecurityStateRepository(prefs, crypto, elapsedRealtimeProvider = { elapsed })

    private fun engine(repository: SecurityStateRepository) =
        ThreatEngine(context, repository, dhizuku, alarmNotifier = notifier, graceWipeScheduler = scheduler)

    /** An armed, live phone with [OLD_PIN]. */
    private fun armed(graceSeconds: Int = 60) {
        keys[PIN_KEY] = KEY
        watchdog = open()
        assertTrue(watchdog.savePin(OLD_HASH, SALT, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        val config = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = graceSeconds, wipeThreshold = 1)
        assertEquals(config, watchdog.saveConfig(config, armedPinVerified = true))
        watchdog.setSecurityState(SecurityState.ARMED_COMPLIANT)
        drainProtectedWrites()
        app = open()
    }

    private fun auditChecks(times: Int = 1) = repeat(times) {
        elapsed += 10_000L
        PostureAudit(context, watchdog, dhizuku, engine(watchdog), expectedSignatureHash = "x").checkTamperOnly()
        drainProtectedWrites()
    }

    private fun keyGone() { keys.remove(PIN_KEY) }
    private fun keyBack() { keys[PIN_KEY] = KEY }

    /** As the PIN screens do it. */
    private fun setNewPin(repository: SecurityStateRepository = app) {
        val manager = PinManager()
        val salt = manager.generateSalt()
        val hash = manager.hashNewPin(NEW_PIN, salt, repository::releasePinKey)
        assertTrue(repository.savePin(hash, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
    }

    private fun tryPin() = decideAuthPinSubmit(app, PinManager()::checkPin, NEW_PIN)

    private fun disarm() = assertTrue(engine(app).cancelPendingWipe())

    private fun state() = open().getSecurityState()

    private fun assertResponses(expected: Int) = assertEquals("responses", expected, responses)

    private fun fresh(cryptoToo: Boolean = true) {
        prefs = InMemorySharedPreferences()
        responses = 0
        onResponse = {}
        if (cryptoToo) crypto = FailingReadsCrypto()
        clearLatches()
    }

    /** Removing the answered mark fails once, then a disarm before the next check: one response only. */
    @Test
    fun `one failed mark removal then a quick disarm starts no second countdown`() {
        fresh()
        armed()
        setNewPin()
        crypto!!.failEncryptFor += "pin_record"
        auditChecks()
        assertResponses(1)
        crypto!!.failEncryptFor.clear()

        assertEquals(AuthPinSubmitDecision.Unlock, tryPin())
        disarm()
        auditChecks(30)

        assertResponses(1)
        assertEquals(SecurityState.ARMED_COMPLIANT, state())
    }

    /** One fault while the loss is answered or the new PIN is saved, then a quick disarm: one response only. */
    @Test
    fun `one fault while a loss is answered or a new PIN is saved leaves one response`() {
        // The answer to the loss cannot be stored.
        fresh()
        armed()
        keyGone()
        onResponse = { crypto!!.failEncryptFor += "pin_record" }
        auditChecks()
        assertResponses(1)
        onResponse = {}
        crypto!!.failEncryptFor.clear()

        setNewPin()
        assertEquals(AuthPinSubmitDecision.Unlock, tryPin())
        disarm()
        auditChecks(30)
        assertResponses(1)
        assertEquals(SecurityState.ARMED_COMPLIANT, state())

        // The mark cannot be read while the new PIN is saved.
        fresh()
        armed()
        keyGone()
        auditChecks()
        assertResponses(1)
        var reads = 0
        crypto!!.onMac = { input ->
            if (input.startsWith("pin_record")) {
                reads++
                if (reads == 2) crypto!!.failMacOnceFor += "pin_record"
            }
        }

        setNewPin()
        assertEquals(AuthPinSubmitDecision.Unlock, tryPin())
        disarm()
        auditChecks(30)
        assertResponses(1)
        assertEquals(SecurityState.ARMED_COMPLIANT, state())
    }

    /** A momentary key error right after the key returns, before the answered mark is removed: one response only. */
    @Test
    fun `a momentary key error after the key returns starts no second countdown`() {
        fresh(cryptoToo = false)
        armed()
        keyGone()
        auditChecks()
        assertResponses(1)

        keyBack()
        disarm()
        FakeAndroidKeyStore.failNextRead(PIN_KEY)
        auditChecks()
        assertEquals(SecurityState.ARMED_COMPLIANT, state())
        auditChecks(30)

        assertResponses(1)
        assertEquals(SecurityState.ARMED_COMPLIANT, state())
    }

    /** A full Keystore failure between the decision and the answer, then a new PIN and a disarm: one response only. */
    @Test
    fun `a full Keystore failure between the decision and the answer leaves one response`() {
        fresh()
        armed(graceSeconds = 60)
        keyGone()
        onResponse = {
            crypto!!.failAll()
            FakeAndroidKeyStore.failLookups()
        }
        auditChecks()
        assertResponses(1)

        onResponse = {}
        crypto!!.failAll(false)
        FakeAndroidKeyStore.failLookups(false)
        clearLatches()

        setNewPin()
        assertEquals(AuthPinSubmitDecision.Unlock, tryPin())
        disarm()
        assertEquals(SecurityState.ARMED_COMPLIANT, state())
        auditChecks(30)

        assertResponses(1)
        assertEquals(SecurityState.ARMED_COMPLIANT, state())
    }

    private companion object {
        const val PIN_KEY = "AirgatePinKey"
        const val OLD_PIN = "135790"
        const val NEW_PIN = "246810"
        val KEY = SecretKeySpec(ByteArray(32) { 7 }, "HmacSHA256")
        val SALT = ByteArray(16) { 2 }

        /** Computed once, with [KEY] in the Keystore: it takes about a second. */
        val OLD_HASH by lazy { PinManager().hashPin(OLD_PIN, SALT, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM) }
    }
}
