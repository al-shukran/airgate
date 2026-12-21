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
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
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

    private fun showWipeScreen(config: AppConfig) {
        val repository = repositoryWith(config)
        composeRule.setContent {
            SimulatedWipeScreen(repository = repository, onResetStreakRequested = {})
        }
    }

    private fun showHome(config: AppConfig) {
        val repository = repositoryWith(config)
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
