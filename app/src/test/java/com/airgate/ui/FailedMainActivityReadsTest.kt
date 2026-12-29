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
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.MainActivity
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import org.junit.After
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/** MainActivity takes the security state from a flow, which gets none from a failed read. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class FailedMainActivityReadsTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    @After
    fun clearLatches() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    @Test
    fun theWipeScreenShowsOnceTheStoredStateCanBeRead() {
        val repository = SecurityStateRepository(ApplicationProvider.getApplicationContext<Context>())
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        repository.setSecurityState(SecurityState.WIPING)
        drainProtectedWrites()
        // As after a restart: the flow of the whole process holds nothing read from the store.
        SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto()).setSecurityState(SecurityState.ARMED_COMPLIANT)
        FakeAndroidKeyStore.failKeyUse()

        ActivityScenario.launch(MainActivity::class.java).use {
            composeRule.waitForIdle()
            composeRule.onNodeWithText(WIPE_ACTION).assertDoesNotExist()
            FakeAndroidKeyStore.failKeyUse(false)

            composeRule.waitUntil(15_000) {
                composeRule.onAllNodesWithText(WIPE_ACTION).fetchSemanticsNodes().isNotEmpty()
            }
        }
    }

    private companion object {
        const val WIPE_ACTION = "Reset Threat Score"
    }
}
