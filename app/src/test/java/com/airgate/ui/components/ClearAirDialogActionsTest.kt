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

import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.ui.theme.AirgateTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/** The dialog's two actions never cover each other, whatever the label, screen width and font size. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirDialogActionsTest {

    @get:Rule
    val composeRule = createEmptyComposeRule()

    /** Every confirm label a [ClearAirDialog] or [PinVerifyDialog] caller passes. */
    private val labels = listOf(
        "Acknowledge", "Allow", "Allow Exact Alarms", "Apply", "Cancel Wipe", "Clear Streak", "Disarm", "OK",
        "Pause", "Replace", "Reset", "Reset Defaults", "Set PIN", "Verify", "Yes, Go Live"
    )

    @Test
    fun confirmAndCancelDoNotOverlapAndAreFullyShown() {
        val failures = mutableListOf<String>()
        for (screen in listOf("w320dp-h640dp-xhdpi", "w360dp-h740dp-xhdpi", "w411dp-h891dp-xhdpi")) {
            for (scale in listOf(1.3f, 1.5f, 1.8f, 2f)) {
                // The dialog has a window of its own, which ignores a LocalDensity override.
                RuntimeEnvironment.setQualifiers(screen)
                RuntimeEnvironment.setFontScale(scale)
                var label by mutableStateOf(labels.first())
                ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
                    scenario.onActivity { activity ->
                        activity.setContent {
                            AirgateTheme {
                                ClearAirDialog(
                                    title = "Bluetooth Detection Required",
                                    body = "The watchdog can only be enabled while Bluetooth detection is allowed. ".repeat(3),
                                    confirmLabel = label,
                                    onConfirm = {},
                                    onDismiss = {}
                                )
                            }
                        }
                    }
                    for (next in labels) {
                        label = next
                        composeRule.waitForIdle()
                        val case = "${screen.substringBefore('-')} x$scale '$next'"
                        val confirm = shownBounds(next, case, failures)
                        val cancel = shownBounds("Cancel", case, failures)
                        if (confirm.overlaps(cancel)) failures += "$case: confirm $confirm covers Cancel $cancel"
                    }
                }
            }
        }
        assertEquals("", failures.joinToString("\n"))
    }

    /** The bounds of the action [text], noting in [failures] when part of it is cut off. */
    private fun shownBounds(text: String, case: String, failures: MutableList<String>) =
        composeRule.onNode(hasText(text) and hasClickAction()).fetchSemanticsNode().let { node ->
            val shown = node.boundsInRoot
            if (shown.width < node.size.width || shown.height < node.size.height) {
                failures += "$case: '$text' shows $shown of ${node.size}"
            }
            shown
        }
}
