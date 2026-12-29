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

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.drainProtectedWrites
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/** A screen takes nothing from a read that failed: not a mode, not a PIN, not an alarm. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class FailedScreenReadsTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    private val prefs = InMemorySharedPreferences()
    private val crypto = FailingReadsCrypto()
    private val live = AppConfig(isEnabled = true, dryRunMode = false)
    private val dry = AppConfig(isEnabled = true, dryRunMode = true)

    @After
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    @Test
    fun wipeScreen_doesNotCallAWipeASimulationWhileItsModeCannotBeRead() {
        provision(live) { setWipeRanLive(true) }
        val repository = open()
        crypto.failAll()

        show { SimulatedWipeScreen(repository = repository, onResetStreakRequested = {}) }
        awaitText("Reset Threat Score")

        composeRule.onNodeWithText("DRY-RUN SIMULATION MODE").assertDoesNotExist()
        composeRule.onNodeWithText("SIMULATED WIPE").assertDoesNotExist()
    }

    @Test
    fun wipeScreen_showsADryRunOnceItsModeCanBeRead() {
        provision(dry)
        val repository = open()
        crypto.failAll()

        show { SimulatedWipeScreen(repository = repository, onResetStreakRequested = {}) }
        awaitText("Reset Threat Score")
        crypto.failAll(false)

        awaitText("DRY-RUN SIMULATION MODE")
    }

    @Test
    fun home_doesNotSayDryWhileTheModeCannotBeRead() {
        provision(live)
        val repository = open()
        crypto.failAll()

        showHome(repository)
        awaitText("Airgate")

        composeRule.onNodeWithText("DRY").assertDoesNotExist()
    }

    @Test
    fun home_saysDryOnceTheModeCanBeRead() {
        provision(dry)
        val repository = open()
        crypto.failAll()

        showHome(repository)
        awaitText("Airgate")
        crypto.failAll(false)

        awaitText("DRY")
    }

    @Test
    fun home_whileAWaitingWipeCannotBeRead_saysNoDryAndOffersToCancelIt() {
        provision(dry) {
            setSecurityState(SecurityState.ALARM_ACTIVE)
            setWipeRetryPending(true)
            setPendingAlarm(PendingAlarm("WIPE FAILED", "rejected", 1L, false))
        }
        // Failing before the repository opens: it has no list of the stored keys yet.
        crypto.failMacFor += listOf("wipe_retry_pending", "protected_key_manifest")

        showHome(open())
        awaitText("Acknowledge with Armed PIN")

        composeRule.onNodeWithText("DRY").assertDoesNotExist()
        composeRule.onNodeWithText("Acknowledge with Armed PIN").performClick()
        composeRule.onNodeWithText("Cancel Pending Wipe").assertExists()
    }

    @Test
    fun home_readsThePinAgainAfterAReadThatFailed() {
        provision(dry.copy(isEnabled = false))
        val repository = open()
        crypto.failMacFor += "pin_record"

        showHome(repository)
        awaitText("Protection Paused")
        readAgain()
        composeRule.onNode(isToggleable()).performScrollTo().performClick()

        composeRule.waitUntil(15_000) { repository.getConfig().isEnabled }
    }

    @Test
    fun home_readsTheStateAgainAfterAReadThatFailed() {
        provision(dry) { setSecurityState(SecurityState.ARMED_COMPLIANT) }
        // Failing before the repository opens: it has not cached the state yet.
        crypto.failMacFor += "security_state"

        showHome(open())
        awaitText("ALARM ACTIVE")
        readAgain()

        awaitText("ARMED COMPLIANT")
    }

    @Test
    fun home_readsTheThreatScoreAgainAfterAReadThatFailed() {
        provision(dry) { setStreak(2) }
        val repository = open()
        crypto.failMacFor += "streak"

        showHome(repository)
        awaitText(clearStreak(AppConfig.MAX_WIPE_THRESHOLD))
        readAgain()

        awaitText(clearStreak(2))
    }

    @Test
    fun home_readsAgainAfterAReadThatFailedOnResume() {
        provision(dry) { setStreak(1) }
        val repository = open()
        val owner = object : LifecycleOwner {
            override val lifecycle = LifecycleRegistry.createUnsafe(this)
        }
        show {
            CompositionLocalProvider(LocalLifecycleOwner provides owner) {
                DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
            }
        }
        awaitText(clearStreak(1))
        // Changed while the screen was away, and unreadable when it comes back.
        open().apply {
            setStreak(2)
            setSecurityState(SecurityState.ALARM_ACTIVE)
        }
        drainProtectedWrites()
        crypto.failMacFor += listOf("streak", "security_state")

        composeRule.runOnIdle { owner.lifecycle.currentState = Lifecycle.State.RESUMED }
        awaitText(clearStreak(AppConfig.MAX_WIPE_THRESHOLD))
        readAgain()

        awaitText(clearStreak(2))
        awaitText("ALARM ACTIVE")
    }

    private fun clearStreak(points: Int) = "Clear Threat Streak ($points pts)"

    @Test
    fun settings_readsThePinAgainAfterAReadThatFailed() {
        provision(dry.copy(isEnabled = false))
        val repository = open()
        crypto.failMacFor += "pin_record"

        show { SettingsScreen(repository, {}, {}, false, {}) }
        awaitText("Reset to factory defaults")
        readAgain()
        composeRule.onNodeWithTag("paranoid_mode_switch").performScrollTo().performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Armed PIN Required").assertDoesNotExist()
        composeRule.waitUntil(15_000) { repository.getConfig().isEnabled }
    }

    @Test
    fun breaches_doNotSayAllClearWhileAPendingAlarmCannotBeRead() {
        provision(dry) { setPendingAlarm(PendingAlarm("Wireless", "Network", 1L, false)) }
        val repository = open()
        crypto.failMacFor += "pending_alarm"

        show { BreachDetailsScreen(repository = repository, onBack = {}, onNavigateToViolationGuide = {}) }
        awaitText("Security Activity")
        composeRule.onNodeWithText("All Clear").assertDoesNotExist()
        readAgain()

        composeRule.onNodeWithText("All Clear").assertDoesNotExist()
    }

    private fun provision(config: AppConfig, prepare: SecurityStateRepository.() -> Unit = {}) {
        val repository = open()
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        assertEquals(config, repository.saveConfig(config))
        repository.prepare()
        drainProtectedWrites()
    }

    /** A new repository, as after a restart: nothing is cached. */
    private fun open() = SecurityStateRepository(prefs, crypto)

    private fun show(screen: @Composable () -> Unit) = composeRule.setContent { screen() }

    private fun showHome(repository: SecurityStateRepository) =
        show { DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {}) }

    private fun awaitText(text: String) = composeRule.waitUntil(15_000) {
        composeRule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
    }

    /** Ends the failure and lets a screen's next retry run. */
    private fun readAgain() {
        crypto.failMacFor.clear()
        composeRule.mainClock.advanceTimeBy(2_000)
        composeRule.waitForIdle()
    }
}
