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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.hasSetTextAction
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.PendingAlarm
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ReviewFollowUpUiTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun repository(): SecurityStateRepository {
        val repository = SecurityStateRepository(InMemorySharedPreferences(), com.airgate.data.crypto.JvmPrefsCrypto())
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        return repository
    }

    @Test
    fun acknowledgingARefusedWipeWithThePin_dropsTheRetry() {
        val repository = repository()
        repository.setSecurityState(SecurityState.ALARM_ACTIVE)
        repository.setWipeRetryPending(true)
        repository.setPendingAlarm(PendingAlarm("WIPE FAILED", "rejected", 1L, false))
        composeRule.setContent {
            DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
        }

        composeRule.onNodeWithText("Acknowledge with Armed PIN").performClick()
        composeRule.onNode(hasSetTextAction()).performTextReplacement("246810")
        composeRule.onNodeWithText("Cancel Wipe").performClick()
        composeRule.waitUntil(15_000) { repository.getPendingAlarm() == null }

        assertFalse(repository.isWipeRetryPending())
    }

    @Test
    fun resetToDefaultsWhileArmed_waitsForThePin() {
        val repository = repository()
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
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Pause Protection").assertExists()
        assertTrue(repository.getConfig().isEnabled)
    }

    @Test
    fun turningTheDebugBlockOffWhileArmed_needsTheCorrectPin() {
        val repository = repository()
        composeRule.setContent {
            SettingsScreen(
                repository = repository,
                onNavigateToPinManagement = {},
                onBack = {},
                useSystemColors = false,
                onUseSystemColorsChange = {}
            )
        }
        fun dialogs() = composeRule.onAllNodesWithText("Allow Debugging").fetchSemanticsNodes().size
        fun open() = composeRule.onNodeWithTag("block_debugging_switch").performScrollTo().performClick()

        open()
        composeRule.onNodeWithText("Cancel").performClick()
        composeRule.waitForIdle()
        assertEquals(0, dialogs())

        open()
        composeRule.onNode(hasSetTextAction()).performTextReplacement("000000")
        composeRule.onNodeWithText("Allow").performClick()
        composeRule.waitUntil(15_000) {
            composeRule.onAllNodesWithText("Incorrect PIN", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        assertEquals(1, dialogs())

        composeRule.onNode(hasSetTextAction()).performTextReplacement("246810")
        composeRule.onNodeWithText("Allow").performClick()
        composeRule.waitUntil(15_000) { dialogs() == 0 }
        assertTrue(repository.getConfig().isEnabled)
    }

    @Test
    fun leavingASettingsScreen_endsItsDeviceOwnerThread() {
        val repository = repository()
        val shown = mutableStateOf(false)
        composeRule.setContent {
            if (shown.value) {
                SettingsScreen(
                    repository = repository,
                    onNavigateToPinManagement = {},
                    onBack = {},
                    useSystemColors = false,
                    onUseSystemColorsChange = {}
                )
            }
        }
        fun threads() = Thread.getAllStackTraces().keys.count { it.isAlive && it.name.startsWith("dhizuku") }
        composeRule.waitForIdle()
        val before = threads()

        repeat(3) {
            shown.value = true
            composeRule.waitForIdle()
            shown.value = false
            composeRule.waitForIdle()
        }

        composeRule.waitUntil(15_000) { threads() <= before }
    }
}
