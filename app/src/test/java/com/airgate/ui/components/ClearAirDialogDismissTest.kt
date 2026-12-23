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

package com.airgate.ui.components

import androidx.activity.ComponentDialog
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/** A PIN check cannot be cancelled, also before the dialog has redrawn itself as checking. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirDialogDismissTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun backInTheFrameAfterVerifyDoesNotDismiss() {
        val repository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto())
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        var dismissals = 0
        composeRule.setContent {
            PinVerifyDialog(repository, "Confirm Action", "Enter your Armed PIN.", onDismiss = { dismissals++ }, onVerified = {})
        }
        composeRule.onNode(hasSetTextAction()).performTextReplacement("000000")
        composeRule.waitForIdle()

        composeRule.mainClock.autoAdvance = false
        composeRule.onNodeWithText("Verify").performClick()
        composeRule.runOnUiThread {
            (ShadowDialog.getLatestDialog() as ComponentDialog).onBackPressedDispatcher.onBackPressed()
        }

        assertEquals(0, dismissals)
    }
}
