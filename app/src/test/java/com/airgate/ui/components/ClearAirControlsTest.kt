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

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsEqualTo
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertTouchHeightIsEqualTo
import androidx.compose.ui.test.assertTouchWidthIsEqualTo
import androidx.compose.ui.test.assertWidthIsEqualTo
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.ResponseTier
import com.airgate.ui.theme.AirgateTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The Clear Air switch, stop slider and segmented control keep the behaviour of the controls they replace. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirControlsTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun switch_callsItsCallbackOncePerClick() {
        var checked by mutableStateOf(false)
        val calls = mutableListOf<Boolean>()
        composeRule.setContent {
            AirgateTheme {
                SettingToggleRow(
                    title = "Title",
                    hint = "Hint",
                    checked = checked,
                    onCheckedChange = {
                        calls += it
                        checked = it
                    },
                    testTag = "switch"
                )
            }
        }

        composeRule.onNodeWithTag("switch").assertIsOff().performClick()
        composeRule.waitForIdle()

        assertEquals(listOf(true), calls)
        composeRule.onNodeWithTag("switch").assertIsOn()
    }

    @Test
    fun switch_isTheOnlyClickTargetOfItsRow_46by28WithA48dpTouchTarget() {
        composeRule.setContent {
            AirgateTheme {
                SettingToggleRow(title = "Title", hint = "Hint", checked = true, onCheckedChange = {}, testTag = "switch")
            }
        }

        composeRule.onAllNodes(hasClickAction()).assertCountEquals(1)
        composeRule.onNodeWithTag("switch")
            .assertWidthIsEqualTo(46.dp).assertHeightIsEqualTo(28.dp)
            .assertTouchWidthIsEqualTo(48.dp).assertTouchHeightIsEqualTo(48.dp)
    }

    /** Day theme: at night edge and ink3 are one colour. */
    @Test
    @Config(qualifiers = "xxhdpi")
    fun offSwitch_drawsItsBorderAndKnobInEdge() {
        var edge = Color.Unspecified
        composeRule.setContent {
            AirgateTheme(darkTheme = false) {
                edge = MaterialTheme.colorScheme.outline
                ClearAirSwitch(checked = false, onCheckedChange = {}, modifier = Modifier.testTag("switch"))
            }
        }

        val image = composeRule.onNodeWithTag("switch").captureToImage().toPixelMap()
        // 3 px to the dp: inside the left border, then the centre of the knob (5 dp in, 18 dp wide).
        assertEquals(edge, image[2, image.height / 2])
        assertEquals(edge, image[14 * 3, image.height / 2])
    }

    @Test
    fun slider_keepsItsRangeAndSteps() {
        var reported: Float? = null
        composeRule.setContent {
            AirgateTheme {
                SliderSettingRow(
                    title = "Title",
                    hint = "Hint",
                    valueText = "3 points",
                    value = 3f,
                    valueRange = 1f..10f,
                    steps = 8,
                    onValueChange = { reported = it },
                    testTag = "slider"
                )
            }
        }

        val slider = composeRule.onNodeWithTag("slider")
        slider.assert(
            SemanticsMatcher.expectValue(SemanticsProperties.ProgressBarRangeInfo, ProgressBarRangeInfo(3f, 1f..10f, 8))
        )
        slider.performSemanticsAction(SemanticsActions.SetProgress) { it(7f) }
        composeRule.waitForIdle()

        assertEquals(7f, reported!!, 0.001f)
    }

    @Test
    fun slider_showsStopsOnlyUpToTenValues() {
        assertEquals(0, sliderStops(0))
        assertEquals(9, sliderStops(7))
        assertEquals(10, sliderStops(8))
        assertEquals(0, sliderStops(9))
    }

    @Test
    fun segmentedControl_reportsTheSelectedOption() {
        var config by mutableStateOf(AppConfig(selfTamperTier = ResponseTier.ALARM_STREAK))
        composeRule.setContent {
            AirgateTheme { HardeningWipeScopeCard(config = config, onConfigChange = { config = it }) }
        }
        val wipe = composeRule.onNodeWithTag("self_tamper_instant_wipe_chip")
        val alarm = composeRule.onNodeWithTag("self_tamper_alarm_streak_chip")
        alarm.assertIsSelected()
        wipe.assertIsNotSelected().performClick()
        composeRule.waitForIdle()

        assertEquals(ResponseTier.INSTANT_WIPE, config.selfTamperTier)
        wipe.assertIsSelected()
        alarm.assertIsNotSelected()
    }
}
