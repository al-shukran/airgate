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
import com.airgate.testutil.afterRestart
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import com.airgate.ui.components.AuthPinSubmitDecision
import com.airgate.ui.components.decideAuthPinSubmit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A lost Armed PIN starts the tamper response once. When a new PIN is set and the
 * response disarmed with it, the same loss starts no second one; a PIN set before
 * any audit check saw the loss does not hide it.
 */
@RunWith(AndroidJUnit4::class)
class LostPinDisarmTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private var prefs: SharedPreferences = InMemorySharedPreferences()
    private var wipes = 0
    private var countdowns = 0
    private var elapsed = 5_000L

    /** The Device Owner refuses every wipe, so it is tried again while the PIN is lost. */
    private var refuseWipes = false

    private val binder = object : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { wipes++; return !refuseWipes }
    }

    private val notifier = object : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() { countdowns++ }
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

    private fun open() = SecurityStateRepository(prefs, elapsedRealtimeProvider = { elapsed })

    private fun engine(repository: SecurityStateRepository) =
        ThreatEngine(context, repository, DhizukuManager(context, binder), alarmNotifier = notifier, graceWipeScheduler = scheduler)

    private fun auditCheck(repository: SecurityStateRepository) {
        PostureAudit(context, repository, DhizukuManager(context, binder), engine(repository), expectedSignatureHash = "x").checkTamperOnly()
        drainProtectedWrites()
    }

    /** As the PIN screens do it; [cutOff]: the app ends right after the save. */
    private fun setPin(repository: SecurityStateRepository, pin: String, cutOff: Boolean = false) {
        val manager = PinManager()
        val salt = manager.generateSalt()
        val hash = manager.hashNewPin(pin, salt, repository::releasePinKey)
        assertTrue(repository.savePin(hash, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        if (!cutOff) repository.clearPinFailures()
    }

    /** The watchdog's repository of an armed, live phone. */
    private fun armed(graceSeconds: Int): SecurityStateRepository {
        val repository = open()
        setPin(repository, "135790")
        val config = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = graceSeconds)
        assertEquals(config, repository.saveConfig(config, armedPinVerified = true))
        repository.setSecurityState(SecurityState.ARMED_COMPLIANT)
        drainProtectedWrites()
        assertFalse("arming latched tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        return repository
    }

    private fun responses() = wipes to countdowns

    /** Lost, answered after [checks] audit checks, a new PIN set and the response disarmed: nothing follows. */
    private fun disarmEndsTheResponse(graceSeconds: Int, checks: Int = 1, restart: Boolean = false, lose: () -> Unit) {
        armed(graceSeconds)
        lose()
        var watchdog = open()
        repeat(checks) { auditCheck(watchdog) }
        assertTrue("the loss is answered", if (graceSeconds > 0) countdowns == 1 else wipes > 0)
        if (restart) {
            prefs = prefs.afterRestart()
            clearLatches()
            watchdog = open()
        }

        val screen = open()
        assertEquals(StoredPin.Lost, screen.readPin())
        setPin(screen, "246810")
        assertEquals(AuthPinSubmitDecision.Unlock, decideAuthPinSubmit(screen, PinManager()::checkPin, "246810"))
        assertTrue(engine(screen).cancelPendingWipe())
        val before = responses()
        repeat(4) { auditCheck(watchdog) }

        assertEquals("the same loss starts no other response", before, responses())
        assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())
        assertTrue(open().isPinUsable())
    }

    private val loseKey = { FakeAndroidKeyStore.Registry.keys.remove(PIN_KEY); Unit }
    private val damageKey = { FakeAndroidKeyStore.damage(PIN_KEY) }
    private val damageRecord = { prefs.edit().putString("pin_record", "enc:damaged").commit(); Unit }

    @Test
    fun `a missing PIN key, 60 seconds of grace`() = disarmEndsTheResponse(60, lose = loseKey)

    @Test
    fun `a missing PIN key, no grace`() = disarmEndsTheResponse(0, lose = loseKey)

    @Test
    fun `a missing PIN key, no grace, the wipe refused`() {
        refuseWipes = true
        disarmEndsTheResponse(0, lose = loseKey)
    }

    @Test
    fun `a missing PIN key, the app restarted during the countdown`() = disarmEndsTheResponse(60, restart = true, lose = loseKey)

    @Test
    fun `a damaged PIN key, 60 seconds of grace`() = disarmEndsTheResponse(60, checks = 3, lose = damageKey)

    @Test
    fun `a damaged PIN key, no grace`() = disarmEndsTheResponse(0, checks = 3, lose = damageKey)

    @Test
    fun `a damaged PIN record, 60 seconds of grace`() = disarmEndsTheResponse(60, lose = damageRecord)

    @Test
    fun `a damaged PIN record, no grace`() = disarmEndsTheResponse(0, lose = damageRecord)

    private fun allKeysLostANewPinDisarms(cutOff: Boolean) {
        armed(60)
        FakeAndroidKeyStore.Registry.keys.clear()
        val watchdog = open()
        repeat(3) { auditCheck(watchdog) }
        assertEquals("simulated: the marker of live settings is lost too", 0, wipes)

        val screen = open()
        assertEquals(StoredPin.Lost, screen.readPin())
        setPin(screen, "246810", cutOff)
        fun tryPin() = decideAuthPinSubmit(screen, PinManager()::checkPin, "246810")
        if (cutOff) {
            // The PIN lockout was kept under the lost keys: the first try starts its first step, 30 seconds.
            assertEquals(AuthPinSubmitDecision.Locked(elapsed + 30_000), tryPin())
            elapsed += 31_000
        }
        assertEquals(AuthPinSubmitDecision.Unlock, tryPin())
        assertTrue(engine(screen).cancelPendingWipe())
        assertEquals(SecurityState.ARMED_COMPLIANT, open().getSecurityState())
        assertTrue(open().isPinUsable())
    }

    @Test
    fun `all keys lost, the first try with a new PIN disarms`() = allKeysLostANewPinDisarms(cutOff = false)

    @Test
    fun `all keys lost, the app ends before the old failed tries are cleared`() = allKeysLostANewPinDisarms(cutOff = true)

    @Test
    fun `a PIN set before the first audit check does not hide the loss`() {
        val watchdog = armed(60)
        loseKey()
        val screen = open()
        assertEquals(StoredPin.Lost, screen.readPin())
        setPin(screen, "246810")

        auditCheck(watchdog)

        assertEquals(0 to 1, responses())
    }

    private companion object {
        const val PIN_KEY = "AirgatePinKey"
    }
}
