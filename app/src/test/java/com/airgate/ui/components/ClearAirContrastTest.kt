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
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.domain.model.SecurityState
import com.airgate.ui.theme.AirgateTheme
import com.airgate.ui.theme.scoreColor
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** Small texts on the status islands reach the spec's 4.5:1, measured on the drawn pixels. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
// Dense enough for glyph strokes to have fully inked pixels.
@Config(qualifiers = "w411dp-h891dp-xxhdpi")
class ClearAirContrastTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun dialHint_day() = assertReadable("Tap the meter to review security activity", dark = false) { Dial() }

    @Test
    fun dialHint_night() = assertReadable("Tap the meter to review security activity", dark = true) { Dial() }

    @Test
    fun atRiskPill_day() = assertReadable("At Risk", dark = false) { Hero() }

    @Test
    fun atRiskPill_night() = assertReadable("At Risk", dark = true) { Hero() }

    @Composable
    private fun Dial() = DashboardThreatScoreCard(
        streak = 2,
        wipeThreshold = 3,
        securityState = SecurityState.ARMED_COMPLIANT,
        isEnabled = true,
        onNavigateToBreaches = {}
    )

    @Composable
    private fun Hero() = ThreatScoreHeroCard(
        streak = 2,
        wipeThreshold = 3,
        isViolated = true,
        isEnabled = true,
        statusColor = MaterialTheme.colorScheme.scoreColor(2, 3),
        progressFraction = 2f / 3f
    )

    /** The fill behind a text node is its commonest colour; the ink is the colour furthest from it. */
    private fun assertReadable(text: String, dark: Boolean, content: @Composable () -> Unit) {
        composeRule.setContent { AirgateTheme(darkTheme = dark) { content() } }

        val image = composeRule.onNodeWithText(text).captureToImage().toPixelMap()
        val pixels = (0 until image.width).flatMap { x -> (0 until image.height).map { y -> image[x, y] } }
        val fill = pixels.groupingBy { it }.eachCount().maxBy { it.value }.key
        val contrast = pixels.maxOf { contrast(it, fill) }

        assertTrue("\"$text\" is $contrast:1", contrast >= 4.5f)
    }

    private fun contrast(a: Color, b: Color): Float =
        (maxOf(a.luminance(), b.luminance()) + 0.05f) / (minOf(a.luminance(), b.luminance()) + 0.05f)
}
