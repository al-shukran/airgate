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

package com.airgate.ui

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Looper
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.KeystoreManager
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.detector.SignalListener
import com.airgate.detector.SystemSettingsDetector
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.SecurityState
import com.airgate.ui.components.PinVerifyDialog
import com.airgate.ui.screens.AuthPinScreen
import com.airgate.ui.screens.DashboardScreen
import com.airgate.ui.screens.PinManagementScreen
import com.airgate.ui.screens.SettingsScreen
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import kotlinx.coroutines.runBlocking
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.GraphicsMode

/**
 * Every protected write raises the generation held in the Android Keystore (a
 * key generation) before it returns. Writes started from the screens and from
 * the main-thread clock detector run on the write thread, so no key is generated
 * on the main thread, and a write still returns only after its generation is
 * recorded.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ProtectedWritesOffMainThreadTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun aProtectedWriteReturnsOnlyOnceTheOutsideGenerationIsRaised() {
        val repository = freshRepository()
        val keystore = KeystoreManager()
        repeat(3) { streak ->
            val before = keystore.stateGeneration() ?: 0L
            var ranOn: Thread? = null
            runBlocking { SecurityStateRepository.write { ranOn = Thread.currentThread(); repository.setStreak(streak + 1) } }
            assertTrue("the write must run on the write thread, not the caller's", ranOn != null && ranOn != Thread.currentThread())
            assertTrue("the outside generation must be raised before the write returns", (keystore.stateGeneration() ?: 0L) > before)
        }
    }

    @Test
    fun afterWritesRunsOnTheMainThreadOnceTheQueuedWritesLanded() {
        val release = java.util.concurrent.CountDownLatch(1)
        var landed = false
        var ranAfterTheWrite: Boolean? = null
        var ranOnMain = false
        SecurityStateRepository.writeAsync {
            release.await(5, java.util.concurrent.TimeUnit.SECONDS)
            landed = true
        }
        SecurityStateRepository.afterWrites {
            ranAfterTheWrite = landed
            ranOnMain = Looper.myLooper() == Looper.getMainLooper()
        }
        release.countDown()
        drainProtectedWrites()
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(true, ranAfterTheWrite)
        assertTrue(ranOnMain)
    }

    @Test
    fun pinDialog_countsAndClearsFailuresOffTheMainThread() {
        val repository = freshRepository()
        setPin(repository)
        val verified = mutableStateOf(false)
        FakeAndroidKeyStore.clearGeneratedOn()
        composeRule.setContent {
            PinVerifyDialog(
                repository = repository,
                title = "Confirm Action",
                description = "Enter your Armed PIN.",
                confirmLabel = "Verify",
                onDismiss = {},
                onVerified = { verified.value = true }
            )
        }

        composeRule.onNode(hasSetTextAction()).performTextReplacement("000000")
        composeRule.onNodeWithText("Verify").performClick()
        awaitWrongPinShown()
        assertEquals(1, repository.getPinFailedAttempts())
        composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
        composeRule.onNodeWithText("Verify").performClick()
        composeRule.waitUntil(15_000) { verified.value }

        assertEquals(0, repository.getPinFailedAttempts())
        assertWritesOffMainThread()
    }

    @Test
    fun pinScreen_countsAndClearsFailuresOffTheMainThread() {
        val repository = freshRepository()
        setPin(repository)
        val authenticated = mutableStateOf(false)
        FakeAndroidKeyStore.clearGeneratedOn()
        composeRule.setContent { AuthPinScreen(repository = repository, onAuthenticated = { authenticated.value = true }) }

        composeRule.onNode(hasSetTextAction()).performTextReplacement("000000")
        composeRule.onNodeWithText("Unlock").performScrollTo().performClick()
        awaitWrongPinShown()
        assertEquals(1, repository.getPinFailedAttempts())
        composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
        composeRule.onNodeWithText("Unlock").performScrollTo().performClick()
        composeRule.waitUntil(15_000) { authenticated.value }

        assertEquals(0, repository.getPinFailedAttempts())
        assertWritesOffMainThread()
    }

    @Test
    fun settings_armsAndSavesOffTheMainThread() {
        val repository = freshRepository()
        setPin(repository)
        FakeAndroidKeyStore.clearGeneratedOn()
        composeRule.setContent {
            SettingsScreen(
                repository = repository,
                onNavigateToPinManagement = {},
                onBack = {},
                useSystemColors = false,
                onUseSystemColorsChange = {}
            )
        }

        composeRule.onNodeWithTag("enable_watchdog_switch").performScrollTo().performClick()
        composeRule.waitUntil(15_000) { repository.getConfig().isEnabled }
        composeRule.onNodeWithTag("threat_limit_slider").performScrollTo()
            .performSemanticsAction(SemanticsActions.SetProgress) { it(2f) }
        composeRule.mainClock.advanceTimeBy(1_000)
        composeRule.waitUntil(15_000) { repository.getConfig().wipeThreshold == 2 }

        assertWritesOffMainThread()
    }

    @Test
    fun dashboard_acknowledgesAndClearsTheStreakOffTheMainThread() {
        val repository = freshRepository()
        setPin(repository)
        repository.setStreak(3)
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        repository.setPendingAlarm(
            PendingAlarm(
                category = "Wireless",
                description = "Network connection detected",
                timestamp = System.currentTimeMillis(),
                isCountdown = false
            )
        )
        FakeAndroidKeyStore.clearGeneratedOn()
        composeRule.setContent {
            DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = { repository.resetStreak() })
        }

        composeRule.onNodeWithText("Acknowledge with Armed PIN").performClick()
        composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
        composeRule.onNodeWithText("Acknowledge").performClick()
        composeRule.waitUntil(15_000) { repository.getPendingAlarm() == null }
        // Let the "Alarm acknowledged." snackbar go, so it does not cover the button.
        composeRule.mainClock.advanceTimeBy(10_000)
        composeRule.onNodeWithText("Clear Threat Streak (3 pts)").performScrollTo().performClick()
        composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
        composeRule.onNodeWithText("Clear Streak").performClick()
        composeRule.waitUntil(15_000) { repository.getStreak() == 0 }

        assertWritesOffMainThread()
    }

    @Test
    fun dashboard_changesStartFromAConfigSavedJustBeforeItOpened() {
        val repository = freshRepository()
        setPin(repository)
        val armed = AppConfig(isEnabled = true, dryRunMode = true, wipeThreshold = 3)
        assertEquals(armed, repository.saveConfig(armed))
        // A save still on the write thread when the screen opens (Settings saves on leaving).
        val release = java.util.concurrent.CountDownLatch(1)
        SecurityStateRepository.writeAsync { release.await(5, java.util.concurrent.TimeUnit.SECONDS) }
        SecurityStateRepository.writeAsync { repository.saveConfig(armed.copy(wipeThreshold = 1)) }
        composeRule.setContent {
            DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
        }
        release.countDown()
        drainProtectedWrites()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("master_activation_switch").performScrollTo().performClick()
        composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
        composeRule.onNodeWithText("Pause").performClick()
        composeRule.waitUntil(15_000) { !repository.getConfig().isEnabled }

        assertEquals("the pause keeps the threshold saved before", 1, repository.getConfig().wipeThreshold)
    }

    @Test
    fun clockDetector_storesItsBaselineOffTheMainThread() {
        val repository = freshRepository()
        repository.saveConfig(AppConfig(clockSkewToleranceMinutes = 5))
        FakeAndroidKeyStore.clearGeneratedOn()
        val listener = object : SignalListener {
            override fun onBreachDetected(event: com.airgate.domain.model.BreachEvent) = Unit
        }

        val detector = SystemSettingsDetector(context, listener, repository) { 0L }
        detector.onReceive(context, Intent(Intent.ACTION_TIMEZONE_CHANGED))

        assertWritesOffMainThread()
    }

    @Test
    fun pinChange_savesOffTheMainThread() {
        val repository = freshRepository()
        setPin(repository)
        composeRule.setContent { PinManagementScreen(repository = repository, onBack = {}) }

        composeRule.onNode(hasText("New PIN (6+ digits)")).performTextReplacement(NEW_PIN)
        composeRule.onNode(hasText("Confirm New PIN")).performTextReplacement(NEW_PIN)
        composeRule.onNodeWithText("Update PIN").performScrollTo().performClick()
        composeRule.onNode(hasText("Armed PIN")).performTextReplacement(PIN)
        FakeAndroidKeyStore.clearGeneratedOn()
        composeRule.onNodeWithText("Replace").performClick()
        // Four 600k-round derivations, several seconds each on a loaded machine.
        composeRule.waitUntil(60_000) {
            composeRule.onAllNodesWithText("PIN updated successfully", substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }

        assertWritesOffMainThread()
    }

    @Test
    fun settings_resetSavesOffTheMainThread() {
        val repository = freshRepository()
        setPin(repository)
        repository.saveConfig(AppConfig(wipeThreshold = 2))
        FakeAndroidKeyStore.clearGeneratedOn()
        composeRule.setContent {
            SettingsScreen(
                repository = repository,
                onNavigateToPinManagement = {},
                onBack = {},
                useSystemColors = false,
                onUseSystemColorsChange = {}
            )
        }

        composeRule.onNodeWithText("Reset to factory defaults").performScrollTo().performClick()
        composeRule.onNodeWithText("Reset Defaults").performClick()
        composeRule.waitUntil(15_000) { repository.getConfig() == AppConfig() }

        assertWritesOffMainThread()
    }

    @Test
    fun enablingTheWatchdogStartsItOnlyAfterTheConfigWriteLands() {
        val repository = freshRepository()
        setPin(repository)
        val shadowApp = shadowOf(context as android.app.Application)
        // Hold the write thread so the enable write cannot land yet.
        val release = java.util.concurrent.CountDownLatch(1)
        SecurityStateRepository.writeAsync { release.await(5, java.util.concurrent.TimeUnit.SECONDS) }
        composeRule.setContent {
            SettingsScreen(
                repository = repository,
                onNavigateToPinManagement = {},
                onBack = {},
                useSystemColors = false,
                onUseSystemColorsChange = {}
            )
        }

        composeRule.onNodeWithTag("enable_watchdog_switch").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertNull("the watchdog must not start before its config write lands", shadowApp.peekNextStartedService())
        assertFalse(repository.getConfig().isEnabled)

        release.countDown()
        drainProtectedWrites()
        shadowOf(Looper.getMainLooper()).idle()
        assertNotNull("the watchdog must start once the config write has landed", shadowApp.peekNextStartedService())
        assertTrue(repository.getConfig().isEnabled)
    }

    /** The try is counted before the PIN is checked: only the shown result ends it. */
    private fun awaitWrongPinShown() = composeRule.waitUntil(15_000) {
        composeRule.onAllNodesWithText("Incorrect PIN", substring = true).fetchSemanticsNodes().isNotEmpty()
    }

    private fun assertWritesOffMainThread() {
        drainProtectedWrites()
        val generated = FakeAndroidKeyStore.generatedOn()
        assertTrue("no protected write ran: $generated", generated.keys.any { it.startsWith("AirgateStateGen.") })
        val onMain = generated.filterValues { it == Looper.getMainLooper().thread }.keys
        assertTrue("keys generated on the main thread: $onMain", onMain.isEmpty())
    }

    private fun freshPrefs(): SharedPreferences {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        return prefs
    }

    private fun freshRepository(): SecurityStateRepository = SecurityStateRepository(freshPrefs())

    private fun setPin(repository: SecurityStateRepository) {
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
    }

    private companion object {
        const val PREFS_NAME = "protected_writes_thread_test_prefs"
        const val PIN = "246810"
        const val NEW_PIN = "135791"
    }
}
