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
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.height
import androidx.core.view.WindowCompat
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.theme.AirgateTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The alarm on the small phone of the frames: the Disarm capsule keeps its size at 200 % font,
 * the footnote is readable and the system bar icons show on the screen background.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp-xxhdpi")
class ClearAirAlarmTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun largeFont_theCapsuleKeepsItsHeightAndTheTextScrolls() {
        val description = mutableStateOf("USB device connected")
        composeRule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                AirgateTheme { Alarm(description.value) }
            }
        }
        val shortTextHeight = capsuleHeight()

        // Longer than any shipped text.
        description.value = LONG_DESCRIPTION

        assertTrue(shortTextHeight >= 56.dp)
        assertEquals(shortTextHeight, capsuleHeight())
        composeRule.onNodeWithText(CAPSULE).assertIsDisplayed()
        composeRule.onNodeWithText(FOOTNOTE).assertIsDisplayed()
        composeRule.onNodeWithText(CATEGORY).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(LONG_DESCRIPTION).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun footnote_day_isReadable() = assertFootnoteReadable(dark = false)

    @Test
    fun footnote_night_isReadable() = assertFootnoteReadable(dark = true)

    @Test
    @Config(qualifiers = "+notnight")
    fun systemBarIcons_areDarkOnTheDayBackground() = assertLightSystemBars(true)

    @Test
    @Config(qualifiers = "+night")
    fun systemBarIcons_areLightOnTheNightBackground() = assertLightSystemBars(false)

    @androidx.compose.runtime.Composable
    private fun Alarm(description: String) = AlarmScreen(
        breachCategory = CATEGORY,
        breachDescription = description,
        isCountdown = true,
        onDismissAlarm = {}
    )

    private fun capsuleHeight(): Dp = composeRule.onNodeWithText(CAPSULE).getBoundsInRoot().height

    private fun assertFootnoteReadable(dark: Boolean) {
        composeRule.setContent { AirgateTheme(darkTheme = dark) { Alarm("USB device connected") } }

        val image = composeRule.onNodeWithText(FOOTNOTE).captureToImage().toPixelMap()
        val pixels = (0 until image.width).flatMap { x -> (0 until image.height).map { y -> image[x, y] } }
        val fill = pixels.groupingBy { it }.eachCount().maxBy { it.value }.key
        val contrast = pixels.maxOf { contrast(it, fill) }

        assertTrue("the footnote is $contrast:1", contrast >= 4.5f)
    }

    private fun contrast(a: Color, b: Color): Float =
        (maxOf(a.luminance(), b.luminance()) + 0.05f) / (minOf(a.luminance(), b.luminance()) + 0.05f)

    /** "Light system bars" are bars over a light background: their icons are dark. */
    private fun assertLightSystemBars(expected: Boolean) {
        val intent = Intent(ApplicationProvider.getApplicationContext<Context>(), AlarmActivity::class.java)
        val controller = Robolectric.buildActivity(AlarmActivity::class.java, intent).setup()
        try {
            val window = controller.get().window
            val bars = WindowCompat.getInsetsController(window, window.decorView)

            assertEquals(expected, bars.isAppearanceLightStatusBars)
            assertEquals(expected, bars.isAppearanceLightNavigationBars)
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private companion object {
        const val CATEGORY = "WIPE FAILED — EXACT ALARM LOST"
        const val CAPSULE = "Disarm & Cancel Wipe"
        const val FOOTNOTE = "Wipe imminent · PIN required to cancel"
        const val LONG_DESCRIPTION =
            "The wipe was rejected by the system; device data has not been erased. The precise countdown " +
                "could no longer be guaranteed (exact-alarm access lost). Check the device before you use it."
    }
}
