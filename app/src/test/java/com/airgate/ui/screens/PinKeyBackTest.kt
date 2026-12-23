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

package com.airgate.ui.screens

import android.content.ComponentName
import android.content.Context
import android.content.SharedPreferences
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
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
import com.airgate.engine.AlarmNotifier
import com.airgate.engine.GraceWipeScheduler
import com.airgate.engine.ThreatEngine
import com.airgate.service.PostureAudit
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.ui.components.AuthPinSubmitDecision
import com.airgate.ui.components.decideAuthPinSubmit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode
import javax.crypto.spec.SecretKeySpec

/**
 * The PIN key is missing for one audit check, then the same key is back: the old
 * PIN is accepted again and no new PIN is set without it.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PinKeyBackTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    private class Binder : DhizukuBinderWrapper {
        var wipes = 0
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int): Boolean { wipes++; return true }
    }

    private class Notifier(context: Context) : AlarmNotifier(context) {
        override fun launch(event: BreachEvent) {}
        override fun launchCountdown() {}
        override fun launchWipeFailure() {}
    }

    private inner class Scheduler : GraceWipeScheduler(context, { now }) {
        override fun canScheduleExactAlarms() = true
        override fun schedule(config: AppConfig): WipeScheduleResult {
            countdowns++
            return WipeScheduleResult.EXACT_SCHEDULED
        }
        override fun scheduleDelay(delayMs: Long) = WipeScheduleResult.EXACT_SCHEDULED
        override fun cancel() {}
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val prefs: SharedPreferences = context.getSharedPreferences("pin_key_back", Context.MODE_PRIVATE)
    private val binder = Binder()
    private var now = 5_000L
    private var countdowns = 0

    /** The app and the watchdog each open their own repository. */
    private fun open() = SecurityStateRepository(prefs, elapsedRealtimeProvider = { now })

    @Before
    fun setUp() {
        prefs.edit().clear().commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    private val keys get() = FakeAndroidKeyStore.Registry.keys

    /** Provisions, runs one audit check while the PIN key is missing, and puts the same key back. */
    private fun keyGoneForOneCheck(): SecurityStateRepository {
        val key = SecretKeySpec(ByteArray(32) { 7 }, "HmacSHA256")
        keys["AirgatePinKey"] = key
        val watchdog = open()
        val manager = PinManager()
        val salt = manager.generateSalt()
        val hash = manager.hashPin(OLD_PIN, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        assertTrue(watchdog.savePin(hash, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        val live = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 60)
        assertEquals(live, watchdog.saveConfig(live, armedPinVerified = true))
        watchdog.setSecurityState(SecurityState.ARMED_COMPLIANT)
        val dhizuku = DhizukuManager(context, binder)
        val engine = ThreatEngine(
            context, watchdog, dhizuku, customWindowMs = 0L, alarmNotifier = Notifier(context), graceWipeScheduler = Scheduler()
        )
        val audit = PostureAudit(context, watchdog, dhizuku, engine, expectedSignatureHash = "x")
        assertFalse(audit.checkTamperOnly())

        keys.remove("AirgatePinKey")
        assertTrue("the loss is answered", audit.checkTamperOnly())
        assertEquals(1, countdowns)
        keys["AirgatePinKey"] = key
        ProtectedPrefsStore.consumeProcessTamperFlag()
        return open()
    }

    @Test
    fun oldPinIsAcceptedOnceItsKeyIsBack() {
        val app = keyGoneForOneCheck()
        assertEquals(AuthPinSubmitDecision.Unlock, decideAuthPinSubmit(app, PinManager()::checkPin, OLD_PIN))
    }

    @Test
    fun unlockScreenOffersNoNewPinOnceTheKeyIsBack() {
        val app = keyGoneForOneCheck()
        composeRule.setContent { AuthPinScreen(repository = app, onAuthenticated = {}) }
        composeRule.onNodeWithText("Re-provision PIN").assertDoesNotExist()
    }

    @Test
    fun newPinSavedWithoutTheOldOneLatchesTamperOnceTheKeyIsBack() {
        val app = keyGoneForOneCheck()
        val saved = app.savePin(ByteArray(32) { 1 }, ByteArray(16) { 2 }, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        assertEquals("saved=true, latched", "true true", "$saved " + ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    private companion object {
        const val OLD_PIN = "246810"
    }
}
