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

import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.MainActivity
import com.airgate.Screen
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.components.QuickActionsBottomBar
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The PIN screen keeps the tab bar closed, and the tab bar keeps its labels whole
 * at 200 % font on a small phone.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirGateTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    private var scenario: ActivityScenario<out ComponentActivity>? = null

    @After
    fun closeActivity() {
        scenario?.close()
    }

    @Test
    fun everyTabIsDisabledWhileThePinScreenShows() {
        scenario = ActivityScenario.launch(MainActivity::class.java)

        listOf("tabDashboard", "tabActivity", "tabSettings", "tabGuide").forEach { tag ->
            composeRule.onNodeWithTag(tag).assertIsNotEnabled().performClick()
            composeRule.onNodeWithText("Create Armed PIN").assertExists()
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h740dp-xhdpi")
    fun tabLabelsStayWholeUpTo200PercentFont() {
        var scale by mutableFloatStateOf(1f)
        show(fontScale = { scale }) {
            QuickActionsBottomBar(currentScreen = Screen.DASHBOARD, onSelect = {})
        }

        for (next in listOf(1f, 1.3f, 1.5f, 2f)) {
            scale = next
            composeRule.waitForIdle()
            assertTabLabelsWhole(scale)
        }
    }

    private fun assertTabLabelsWhole(scale: Float) {
        listOf("Home", "Activity", "Settings", "Guide").forEach { label ->
            val layouts = mutableListOf<TextLayoutResult>()
            composeRule.onNodeWithText(label, useUnmergedTree = true).fetchSemanticsNode()
                .config[SemanticsActions.GetTextLayoutResult].action!!.invoke(layouts)
            val layout = layouts.single()
            // Not hasVisualOverflow: a text with an ellipsis reports it even when the word fits.
            assertTrue(
                "$label is cut at font scale $scale",
                !layout.isLineEllipsized(0) &&
                    layout.multiParagraph.maxIntrinsicWidth <= layout.layoutInput.constraints.maxWidth
            )
        }
    }

    private fun show(fontScale: () -> Float = { 1f }, content: @Composable () -> Unit) {
        val launched = ActivityScenario.launch(ComponentActivity::class.java)
        scenario = launched
        launched.onActivity { activity ->
            activity.setContent {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale())) {
                    AirgateTheme { content() }
                }
            }
        }
    }
}
