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
import android.os.Looper
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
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

    /**
     * AlarmNotifier launches with CLEAR_TOP | SINGLE_TOP, so a countdown that starts while
     * a plain alarm is on screen reaches the same activity through onNewIntent. The screen
     * and its PIN dialog must then say a wipe is pending.
     */
    @Test
    fun countdownArrivingOnAPlainAlarm_pinDialogSaysThePendingWipeIsCancelled() {
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = false)).setup()
        try {
            controller.newIntent(Intent(ApplicationProvider.getApplicationContext<Context>(), AlarmActivity::class.java)
                .putExtra("is_countdown", true))
            shadowOf(Looper.getMainLooper()).idle()

            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
            // The breach that raised the alarm stays named: the countdown intent carries no category.
            composeRule.onNodeWithText("Wireless").assertIsDisplayed()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /** A later plain alarm must not hide a running countdown. */
    @Test
    fun plainAlarmArrivingOnACountdown_staysACountdown() {
        setState(SecurityState.COUNTDOWN_WIPE)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = true)).setup()
        try {
            controller.newIntent(
                alarmIntent(isCountdown = false)
                    .putExtra("breach_category", "USB")
                    .putExtra("breach_description", "USB data session detected")
            )
            shadowOf(Looper.getMainLooper()).idle()

            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()
            composeRule.onNodeWithText("USB data session detected").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /** A plain breach during a running countdown launches a fresh alarm with is_countdown=false. */
    @Test
    fun plainAlarmLaunchedDuringACountdown_pinDialogSaysThePendingWipeIsCancelled() {
        setState(SecurityState.COUNTDOWN_WIPE)

        launch(isCountdown = false).use {
            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Cancel Wipe").performClick()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertIsDisplayed()
        }
    }

    /** A refused wipe ends the countdown: the alarm it raises must not offer to cancel a wipe. */
    @Test
    fun wipeFailureArrivingOnACountdown_pinDialogDoesNotOfferToCancelAWipe() {
        setState(SecurityState.COUNTDOWN_WIPE)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = true)).setup()
        try {
            setState(SecurityState.ALARM_ACTIVE)
            controller.newIntent(
                alarmIntent(isCountdown = false)
                    .putExtra("breach_category", "WIPE FAILED")
                    .putExtra("breach_description", "The wipe was rejected by the system; device data has not been erased.")
            )
            shadowOf(Looper.getMainLooper()).idle()

            composeRule.onNodeWithText("Security Breach").assertIsDisplayed()
            composeRule.onNodeWithText("Disarm & Dismiss Alarm").performClick()
            composeRule.onNodeWithText("Enter your Armed PIN to disarm and dismiss this alarm.").assertIsDisplayed()
            composeRule.onNodeWithText("Cancel Pending Wipe").assertDoesNotExist()
        } finally {
            controller.pause().stop().destroy()
        }
    }

    /** A wipe that fires while the countdown alarm is open closes it: no wipe is left to cancel. */
    @Test
    fun wipeExecutedWhileTheCountdownIsShown_closesTheAlarm() {
        setState(SecurityState.COUNTDOWN_WIPE)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, alarmIntent(isCountdown = true)).setup()
        try {
            composeRule.onNodeWithText("Wipe Imminent").assertIsDisplayed()

            setState(SecurityState.WIPING)
            shadowOf(Looper.getMainLooper()).idle()
            composeRule.waitForIdle()

            assertTrue(controller.get().isFinishing)
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private fun setState(state: SecurityState) =
        SecurityStateRepository(ApplicationProvider.getApplicationContext<Context>()).setSecurityState(state)

    private fun launch(isCountdown: Boolean): ActivityScenario<AlarmActivity> =
        ActivityScenario.launch(alarmIntent(isCountdown))

    private fun alarmIntent(isCountdown: Boolean): Intent {
        val context = ApplicationProvider.getApplicationContext<Context>()
        return Intent(context, AlarmActivity::class.java)
            .putExtra("breach_category", "Wireless")
            .putExtra("breach_description", "Network connection detected")
            .putExtra("is_countdown", isCountdown)
    }
}
