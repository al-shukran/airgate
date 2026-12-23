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
 */package com.airgate.ui.screens

import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.PendingAlarm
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

/** Screens opened while the Keystore cannot read the stored values never save or keep the fallbacks. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class UnreadableSettingsUiTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    private val prefs = InMemorySharedPreferences()
    private val crypto = FailingReadsCrypto()

    @After
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    private fun provision(config: AppConfig): SecurityStateRepository {
        val repository = SecurityStateRepository(prefs, crypto)
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        assertEquals(config, repository.saveConfig(config))
        return repository
    }

    @Test
    fun settingsOpenedDuringAFailure_waitForTheStoredValuesAndSaveNoFallback() {
        val config = AppConfig(isEnabled = false, wipeThreshold = 7, graceWindowSeconds = 120)
        provision(config)
        val repository = SecurityStateRepository(prefs, crypto)
        crypto.failMacFor += "config_"
        val shown = androidx.compose.runtime.mutableStateOf(true)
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
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Reset to factory defaults").assertDoesNotExist()

        crypto.failMacFor.clear()
        composeRule.waitUntil(15_000) {
            composeRule.onAllNodesWithText("Reset to factory defaults").fetchSemanticsNodes().isNotEmpty()
        }
        shown.value = false
        composeRule.waitForIdle()
        drainProtectedWrites()
        assertEquals(config, repository.getConfig())
    }

    @Test
    fun dashboardOpenedDuringAFailure_showsThePendingAlarmOnceItCanBeRead() {
        provision(AppConfig(isEnabled = true)).setPendingAlarm(PendingAlarm("Wireless", "Network", 1L, false))
        val repository = SecurityStateRepository(prefs, crypto)
        crypto.failAll()
        composeRule.setContent {
            DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
        }
        composeRule.waitForIdle()

        crypto.failAll(false)
        composeRule.waitUntil(15_000) {
            composeRule.onAllNodesWithText("SECURITY ALARM", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
    }
}
