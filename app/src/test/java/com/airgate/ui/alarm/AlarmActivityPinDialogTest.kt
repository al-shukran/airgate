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

package com.airgate.ui.alarm

import android.content.Context
import android.content.Intent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/**
 * The full-screen alarm's PIN dialog must state only what the PIN really does:
 * a plain breach alarm has no scheduled wipe, so its dialog must not promise to
 * cancel one (issue #1); a countdown alarm's dialog must say the wipe is cancelled.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AlarmActivityPinDialogTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    @Test
    fun plainAlarm_pinDialog_doesNotMentionAPendingWipe() {
        launch(isCountdown = false).use {
            composeRule.onNodeWithText("Disarm & Dismiss Alarm").performClick()

            composeRule.onNodeWithText("Enter your Armed PIN", substring = true).assertIsDisplayed()
            composeRule.onNodeWithText("wipe", substring = true, ignoreCase = true).assertDoesNotExist()
        }
    }

    @Test
    fun countdownAlarm_pinDialog_saysThePendingWipeIsCancelled() {
        launch(isCountdown = true).use {
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()

            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
            composeRule.onNodeWithText(
                "Enter your Armed PIN to cancel the pending wipe and dismiss this alarm."
            ).assertIsDisplayed()
            composeRule.onNodeWithText("Cancel Wipe").assertIsDisplayed()
        }
    }

    private fun launch(isCountdown: Boolean): ActivityScenario<AlarmActivity> {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val intent = Intent(context, AlarmActivity::class.java)
            .putExtra("breach_category", "Wireless")
            .putExtra("breach_description", "Network connection detected")
            .putExtra("is_countdown", isCountdown)
        return ActivityScenario.launch(intent)
    }
}
