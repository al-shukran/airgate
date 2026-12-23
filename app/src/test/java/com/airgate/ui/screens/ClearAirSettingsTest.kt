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

import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/** The Clear Air Settings screen. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirSettingsTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun showSettings(repository: SecurityStateRepository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto())) {
        composeRule.setContent {
            AirgateTheme {
                SettingsScreen(
                    repository = repository,
                    onNavigateToPinManagement = {},
                    onBack = {},
                    useSystemColors = false,
                    onUseSystemColorsChange = {}
                )
            }
        }
    }

    @Test
    fun systemColorsRowNamesTheClearAirColors() {
        showSettings()

        composeRule.onNodeWithText("Keep Airgate's Clear Air colors, or follow the device theme colors (Android 12+).")
            .performScrollTo()
            .assertExists()
        composeRule.onNodeWithText("#0055EA", substring = true).assertDoesNotExist()
    }
}
