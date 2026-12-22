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

import android.animation.ValueAnimator
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Text
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.width
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/** The shared Clear Air components: capsule, error line, island and top bar. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirComponentsTest {

    @get:Rule
    val composeRule = createComposeRule()

    @After
    fun restoreAnimations() = setAnimatorDurationScale(1f)

    /** What "Remove animations" sets; the setter is hidden from the SDK. */
    private fun setAnimatorDurationScale(scale: Float) {
        ValueAnimator::class.java.getMethod("setDurationScale", Float::class.javaPrimitiveType).invoke(null, scale)
    }

    @Test
    fun disabledCapsule_isNotEnabledAndIgnoresTaps() {
        var clicks = 0
        composeRule.setContent {
            AirgateTheme {
                Column {
                    CapsuleStyle.entries.forEach {
                        PrimaryActionButton(text = it.name, onClick = { clicks++ }, enabled = false, style = it)
                    }
                }
            }
        }

        CapsuleStyle.entries.forEach {
            composeRule.onNodeWithText(it.name).assertIsNotEnabled().performClick()
        }
        composeRule.waitForIdle()

        assertEquals(0, clicks)
    }

    @Test
    fun enabledCapsule_callsOnClickOnce() {
        var clicks = 0
        composeRule.setContent {
            AirgateTheme { PrimaryActionButton(text = "Go", onClick = { clicks++ }, small = true) }
        }

        composeRule.onNodeWithText("Go").assertIsEnabled().performClick()
        composeRule.waitForIdle()

        assertEquals(1, clicks)
    }

    private fun pressedWidthLoss(): Dp {
        composeRule.setContent {
            AirgateTheme { PrimaryActionButton(text = "Go", onClick = {}) }
        }
        val button = composeRule.onNodeWithText("Go")
        val resting = button.getBoundsInRoot().width
        button.performTouchInput { down(center) }
        composeRule.mainClock.advanceTimeBy(2_000)
        return resting - button.getBoundsInRoot().width
    }

    @Test
    fun pressedCapsule_scalesDown() {
        setAnimatorDurationScale(1f)
        assertTrue(pressedWidthLoss() > 1.dp)
    }

    @Test
    fun pressedCapsule_doesNotScale_whenAnimationsAreRemoved() {
        setAnimatorDurationScale(0f)
        assertEquals(0.dp, pressedWidthLoss())
    }

    @Test
    fun errorLine_keepsItsMessageAsATextNodeAfterTheGlyph() {
        composeRule.setContent {
            AirgateTheme { ErrorText("PINs do not match.") }
        }

        val message = composeRule.onNodeWithText("PINs do not match.")
        message.assertIsDisplayed()
        // 4 inset + 16 glyph + 6 gap.
        assertTrue(message.getBoundsInRoot().left >= 26.dp)
    }

    @Test
    fun everyIslandStyle_composes() {
        composeRule.setContent {
            AirgateTheme {
                Column {
                    IslandStyle.entries.forEach { style ->
                        Island(style = style) { Text(style.name) }
                    }
                }
            }
        }

        IslandStyle.entries.forEach { composeRule.onNodeWithText(it.name).assertIsDisplayed() }
    }

    @Test
    fun backBar_keepsItsTitleAndBackAction() {
        var backs = 0
        composeRule.setContent {
            AirgateTheme { BackNavigationTopAppBar(title = "Guide", onBack = { backs++ }) }
        }

        composeRule.onNodeWithText("Guide").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Back").performClick()
        composeRule.waitForIdle()

        assertEquals(1, backs)
    }
}
