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

import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/** Item 18: a pause the store refused shows a message. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ReviewListUiFollowUpTest {

    @get:Rule
    val keyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @After
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun refusedPause_showsAMessage() {
        val crypto = FailingReadsCrypto(JvmPrefsCrypto())
        val repository = SecurityStateRepository(InMemorySharedPreferences(), crypto) { 0L }
        val pinManager = PinManager()
        val salt = ByteArray(16) { 2 }
        assertTrue(
            repository.savePin(
                pinManager.hashPin("246810", salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM),
                salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM
            )
        )
        val armed = AppConfig(isEnabled = true, dryRunMode = true)
        assertEquals(armed, repository.saveConfig(armed, armedPinVerified = true))
        crypto.failEncryptFor += setOf(
            "config_is_enabled", "config_wipe_threshold", "config_notif_per_breach", "config_notif_tail_mins",
            "config_grace_window_secs", "config_safety_net_mins", "config_clock_skew_mins", "config_include_frp",
            "config_aggressive_mode", "config_dry_run_mode", "config_self_tamper_tier",
            "config_device_protection_alarm", "config_block_debugging_features"
        )

        composeRule.setContent {
            DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
        }
        composeRule.onNodeWithTag("master_activation_switch").performClick()
        composeRule.onNode(hasSetTextAction()).performTextReplacement("246810")
        composeRule.onNodeWithText("Pause").performClick()
        composeRule.waitUntil(15_000) {
            composeRule.onAllNodesWithText("The pause could not be saved. Try again.").fetchSemanticsNodes().isNotEmpty()
        }
        assertTrue(repository.getConfig().isEnabled)
    }
}
