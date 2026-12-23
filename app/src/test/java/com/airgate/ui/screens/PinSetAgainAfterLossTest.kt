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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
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
import java.security.KeyStore

/**
 * A lost Armed PIN starts one countdown. Once a new PIN is set on the unlock
 * screen and the countdown is cancelled with it, no audit check starts another.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PinSetAgainAfterLossTest {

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
    private val prefs: SharedPreferences = context.getSharedPreferences("pin_set_again_after_loss", Context.MODE_PRIVATE)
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

    @Test
    fun lostPinKey_newPinAndDisarm_startNoSecondCountdown() = assertOneCountdown {
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("AirgatePinKey")
    }

    @Test
    fun unreadablePinRecord_newPinAndDisarm_startNoSecondCountdown() = assertOneCountdown {
        prefs.edit().putString("pin_record", "enc:broken").commit()
    }

    @Test
    fun missingPinRecord_newPinAndDisarm_startNoSecondCountdown() = assertOneCountdown {
        prefs.edit().remove("pin_record").commit()
    }

    private fun assertOneCountdown(losePin: () -> Unit) {
        val watchdog = open()
        provision(watchdog)
        val dhizuku = DhizukuManager(context, binder)
        val engine = ThreatEngine(
            context, watchdog, dhizuku, customWindowMs = 0L, alarmNotifier = Notifier(context), graceWipeScheduler = Scheduler()
        )
        val audit = PostureAudit(context, watchdog, dhizuku, engine, expectedSignatureHash = "x")
        assertFalse(audit.checkTamperOnly())

        losePin()
        assertTrue("a lost PIN starts the tamper response", audit.checkTamperOnly())
        assertEquals(SecurityState.COUNTDOWN_WIPE, watchdog.getSecurityState())
        assertEquals(1, countdowns)

        val app = open()
        setNewPinOnUnlockScreen(app)
        val outcome = decideAuthPinSubmit(app, PinManager()::checkPin, NEW_PIN)
        assertEquals(AuthPinSubmitDecision.Unlock, outcome)
        assertTrue(engine.cancelPendingWipe())

        repeat(30) {
            now += 10_000L
            audit.checkTamperOnly()
            engine.reconcilePendingWipe()
        }
        assertEquals("no second countdown", 1, countdowns)
        assertEquals("no wipe", 0, binder.wipes)
        assertEquals(SecurityState.ARMED_COMPLIANT, watchdog.getSecurityState())
    }

    private fun provision(repository: SecurityStateRepository) {
        val manager = PinManager()
        val salt = manager.generateSalt()
        val hash = manager.hashNewPin("246810", salt) { true }
        assertTrue(repository.savePin(hash, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM))
        val live = AppConfig(isEnabled = true, dryRunMode = false, graceWindowSeconds = 60)
        assertEquals(live, repository.saveConfig(live, armedPinVerified = true))
        repository.setSecurityState(SecurityState.ARMED_COMPLIANT)
    }

    private fun setNewPinOnUnlockScreen(repository: SecurityStateRepository) {
        val authenticated = mutableStateOf(false)
        composeRule.setContent { AuthPinScreen(repository = repository, onAuthenticated = { authenticated.value = true }) }
        composeRule.onNodeWithText("Re-provision PIN").performScrollTo().performClick()
        composeRule.onNode(hasText("New PIN (6+ digits)")).performTextReplacement(NEW_PIN)
        composeRule.onNode(hasText("Confirm PIN")).performTextReplacement(NEW_PIN)
        composeRule.onNodeWithText("Set PIN & Continue").performScrollTo().performClick()
        composeRule.waitUntil(timeoutMillis = 15_000) { authenticated.value }
    }

    private companion object {
        const val NEW_PIN = "135790"
    }
}
