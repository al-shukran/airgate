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

import android.content.Context
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/** Status texts must agree with the stored mode and protection switch. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class StatusTextTruthTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun liveWipeScreen_doesNotClaimDryRun() {
        showWipeScreen(AppConfig(dryRunMode = false))

        composeRule.onNodeWithText("LIVE WIPE MODE").assertIsDisplayed()
        composeRule.onNodeWithText("DRY-RUN SIMULATION MODE").assertDoesNotExist()
    }

    @Test
    fun dryRunWipeScreen_saysDryRun() {
        showWipeScreen(AppConfig(dryRunMode = true))

        composeRule.onNodeWithText("DRY-RUN SIMULATION MODE").assertIsDisplayed()
        composeRule.onNodeWithText("LIVE WIPE MODE").assertDoesNotExist()
    }

    @Test
    fun pausedHome_doesNotClaimArmed() {
        showHome(AppConfig(isEnabled = false))

        composeRule.onNodeWithText("Protection Paused").assertExists()
        composeRule.onNodeWithText("PAUSED").assertExists()
        composeRule.onNodeWithText("ARMED COMPLIANT").assertDoesNotExist()
    }

    @Test
    fun enabledHome_saysArmed() {
        showHome(AppConfig(isEnabled = true))

        composeRule.onNodeWithText("ARMED COMPLIANT").assertExists()
    }

    /** A countdown keeps the mode it started in, whatever Dry-Run says now. */
    @Test
    fun homeModePill_saysLiveDuringACountdownThatStartedLive() {
        showHome(AppConfig(dryRunMode = true)) {
            setCountdownLive(true)
            setSecurityState(SecurityState.COUNTDOWN_WIPE)
        }

        composeRule.onNodeWithText("LIVE").assertExists()
        composeRule.onNodeWithText("DRY").assertDoesNotExist()
    }

    @Test
    fun homeModePill_staysDryDuringADryCountdown() {
        showHome(AppConfig(dryRunMode = true)) {
            setCountdownLive(false)
            setSecurityState(SecurityState.COUNTDOWN_WIPE)
        }

        composeRule.onNodeWithText("DRY").assertExists()
    }

    /** A refused wipe runs again as a real one. */
    @Test
    fun homeModePill_saysLiveWhileARefusedWipeWaitsToRunAgain() {
        showHome(AppConfig(dryRunMode = true)) {
            setWipeRetryPending(true)
            setSecurityState(SecurityState.ALARM_ACTIVE)
        }

        composeRule.onNodeWithText("LIVE").assertExists()
    }

    /** The mode of an earlier countdown says nothing once none is running. */
    @Test
    fun homeModePill_showsTheSettingAfterALiveCountdownEnded() {
        showHome(AppConfig(dryRunMode = true)) { setCountdownLive(true) }

        composeRule.onNodeWithText("DRY").assertExists()
    }

    @Test
    fun homeModePill_followsACountdownThatStartedWhileHomeWasAway() {
        val owner = object : LifecycleOwner {
            val registry = LifecycleRegistry.createUnsafe(this)
            override val lifecycle: Lifecycle get() = registry
        }
        owner.registry.currentState = Lifecycle.State.RESUMED
        val repository = repositoryWith(AppConfig(dryRunMode = true))
        composeRule.setContent {
            CompositionLocalProvider(LocalLifecycleOwner provides owner) {
                DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
            }
        }
        composeRule.onNodeWithText("DRY").assertExists()

        composeRule.runOnIdle {
            owner.registry.handleLifecycleEvent(Lifecycle.Event.ON_PAUSE)
            repository.setCountdownLive(true)
            repository.setSecurityState(SecurityState.COUNTDOWN_WIPE)
            owner.registry.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
        }

        composeRule.onNodeWithText("LIVE").assertExists()
    }

    @Test
    fun pausedGuide_doesNotClaimActiveNetworkMonitoring() {
        showGuide(AppConfig(isEnabled = false))

        composeRule.onNodeWithText("0 Layers Active").assertExists()
        composeRule.onNodeWithText("Paused").assertExists()
        composeRule.onNodeWithText("Active").assertDoesNotExist()
    }

    @Test
    fun enabledGuide_countsTheActiveNetworkMonitor() {
        showGuide(AppConfig(isEnabled = true))

        composeRule.onNodeWithText("Active").assertExists()
        composeRule.onNodeWithText("1 Layer Active").assertExists()
    }

    private fun showWipeScreen(config: AppConfig, ranLive: Boolean? = null) {
        val repository = repositoryWith(config)
        ranLive?.let { repository.setWipeRanLive(it) }
        composeRule.setContent {
            SimulatedWipeScreen(repository = repository, onResetStreakRequested = {})
        }
    }

    @Test
    fun liveWipe_isNotRelabelledByTurningDryRunOn() {
        showWipeScreen(AppConfig(dryRunMode = true), ranLive = true)

        composeRule.onNodeWithText("LIVE WIPE MODE").assertIsDisplayed()
        composeRule.onNodeWithText("FACTORY RESET PENDING").assertExists()
        composeRule.onNodeWithText("SIMULATED WIPE").assertDoesNotExist()
    }

    @Test
    fun simulatedWipe_isNotRelabelledByTurningDryRunOff() {
        showWipeScreen(AppConfig(dryRunMode = false), ranLive = false)

        composeRule.onNodeWithText("DRY-RUN SIMULATION MODE").assertIsDisplayed()
        composeRule.onNodeWithText("LIVE WIPE MODE").assertDoesNotExist()
    }

    @Test
    fun pausedBreaches_doesNotClaimSafe() {
        showBreaches(AppConfig(isEnabled = false))

        composeRule.onNodeWithText("Paused").assertExists()
        composeRule.onNodeWithText("No threat points are recorded. Protection is paused.").assertExists()
        composeRule.onNodeWithText("All Clear").assertDoesNotExist()
    }

    @Test
    fun enabledBreaches_saysAllClear() {
        showBreaches(AppConfig(isEnabled = true))

        composeRule.onNodeWithText("All Clear").assertExists()
    }

    @Test
    fun guideHero_claimsNoBlanketLockdown() {
        showGuide(AppConfig(isEnabled = false))

        composeRule.onNodeWithText("locked down", substring = true).assertDoesNotExist()
    }

    private fun showBreaches(config: AppConfig) {
        val repository = repositoryWith(config)
        composeRule.setContent {
            BreachDetailsScreen(repository = repository, onBack = {}, onNavigateToViolationGuide = {})
        }
    }

    private fun showHome(config: AppConfig, prepare: SecurityStateRepository.() -> Unit = {}) {
        val repository = repositoryWith(config).apply(prepare)
        composeRule.setContent {
            DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
        }
    }

    private fun showGuide(config: AppConfig) {
        val repository = repositoryWith(config)
        composeRule.setContent { ProtectionVectorsContent(repository) }
        // The shield check resolves off the main thread.
        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithText("Checking…").fetchSemanticsNodes().isEmpty()
        }
    }

    private fun repositoryWith(config: AppConfig): SecurityStateRepository {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefs = context.getSharedPreferences("status_text_truth_test", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        val repository = SecurityStateRepository(prefs)
        // Arming is refused without a usable Armed PIN.
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(
            pinManager.hashPin("246810", salt), salt,
            PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM
        )
        assertEquals(config.isEnabled, repository.saveConfig(config).isEnabled)
        return repository
    }
}
