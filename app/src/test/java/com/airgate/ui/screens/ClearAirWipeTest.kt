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

package com.airgate.ui.screens

import android.animation.ValueAnimator
import android.content.Context
import android.content.res.Configuration
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.components.ThreatScoreMeter
import com.airgate.ui.components.WipeBeacon
import com.airgate.ui.theme.AirgateTheme
import com.airgate.ui.theme.WipePalette
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The wipe screen's Clear Air rules that show only in what is drawn. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp-xxhdpi")
class ClearAirWipeTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createAndroidComposeRule<ComponentActivity>()

    @After
    fun restoreAnimations() = setAnimatorDurationScale(1f)

    @Test
    fun systemBarIcons_areLightOnTheCrimsonAndReturnAfter() {
        var wiping by mutableStateOf(false)
        composeRule.setContent { AirgateTheme(darkTheme = false) { if (wiping) WipeScreen(live = true) else Text("Home") } }
        // What the day theme sets: dark icons.
        composeRule.runOnUiThread {
            bars().isAppearanceLightStatusBars = true
            bars().isAppearanceLightNavigationBars = true
        }

        wiping = true
        composeRule.waitForIdle()
        composeRule.runOnUiThread {
            assertFalse(bars().isAppearanceLightStatusBars)
            assertFalse(bars().isAppearanceLightNavigationBars)
        }

        wiping = false
        composeRule.waitForIdle()
        composeRule.runOnUiThread {
            assertEquals(true, bars().isAppearanceLightStatusBars)
            assertEquals(true, bars().isAppearanceLightNavigationBars)
        }
    }

    @Test
    fun systemBarIcons_belowApi29_leaveTheNavigationBarAlone() {
        var wiping by mutableStateOf(false)
        composeRule.setContent { if (wiping) LightSystemBarIcons(sdk = 28) }
        composeRule.runOnUiThread {
            bars().isAppearanceLightStatusBars = true
            bars().isAppearanceLightNavigationBars = true
        }

        wiping = true
        composeRule.waitForIdle()
        composeRule.runOnUiThread {
            assertFalse(bars().isAppearanceLightStatusBars)
            assertTrue(bars().isAppearanceLightNavigationBars)
        }
    }

    @Test
    fun systemBarIcons_stayLightAcrossAConfigurationChange() {
        var wiping by mutableStateOf(false)
        // As MainActivity does; in day mode this asks for dark icons, and again on each configuration change.
        composeRule.runOnUiThread { composeRule.activity.enableEdgeToEdge() }
        composeRule.setContent { AirgateTheme(darkTheme = false) { if (wiping) WipeScreen(live = true) else Text("Home") } }
        wiping = true
        composeRule.waitForIdle()

        composeRule.runOnUiThread {
            val keyboardAttached = Configuration(composeRule.activity.resources.configuration)
                .apply { keyboard = Configuration.KEYBOARD_QWERTY }
            composeRule.activity.window.decorView.dispatchConfigurationChanged(keyboardAttached)
        }
        composeRule.waitForIdle()
        composeRule.runOnUiThread {
            assertFalse(bars().isAppearanceLightStatusBars)
            assertFalse(bars().isAppearanceLightNavigationBars)
        }

        wiping = false
        composeRule.waitForIdle()
        composeRule.runOnUiThread {
            assertTrue(bars().isAppearanceLightStatusBars)
            assertTrue(bars().isAppearanceLightNavigationBars)
        }
    }

    /** Only a dry run may call the actions simulated. */
    @Test
    fun actionsHeading_saysSimulatedOnlyInADryRun() {
        var live by mutableStateOf(true)
        composeRule.setContent { AirgateTheme { key(live) { WipeScreen(live) } } }

        composeRule.onNodeWithText("DESTRUCTIVE ACTIONS").assertExists()
        composeRule.onAllNodes(hasText("simulat", substring = true, ignoreCase = true)).assertCountEquals(0)

        live = false
        composeRule.onNodeWithText("SIMULATED DESTRUCTIVE ACTIONS").assertExists()
    }

    /** A factory reset formats the data partition; it does not overwrite it with zeroes. */
    @Test
    fun theWipeScreen_promisesNoOverwrite() {
        composeRule.setContent { AirgateTheme { WipeScreen(live = true) } }

        composeRule.onNodeWithText("Factory reset that erases all data in internal storage").assertExists()
        listOf("zero", "overwrite").forEach {
            composeRule.onAllNodes(hasText(it, substring = true, ignoreCase = true)).assertCountEquals(0)
        }
    }

    /** FRP data is erased only when the owner included it. */
    @Test
    fun theFrpRow_isShownOnlyWhenFrpDataIsIncluded() {
        var included by mutableStateOf(false)
        composeRule.setContent { AirgateTheme { key(included) { WipeScreen(live = true, includeFrp = included) } } }

        composeRule.onNodeWithText("Factory Reset Protection (FRP) data clear").assertDoesNotExist()

        included = true
        composeRule.onNodeWithText("Factory Reset Protection (FRP) data clear").assertExists()
    }

    @Test
    fun beacon_pulses() = assertNotEquals(Color.Black, pixelOnThePulseRing(animatorScale = 1f))

    @Test
    fun beacon_doesNotPulse_whenAnimationsAreRemoved() =
        assertEquals(Color.Black, pixelOnThePulseRing(animatorScale = 0f))

    @Test
    fun liveStatus_isTheLightBadgeWithDeepRedText() {
        composeRule.setContent { AirgateTheme { WipeScreen(live = true) } }

        val pixels = drawnPixels("LIVE WIPE — THIS DEVICE WILL BE FACTORY-RESET")
        val fill = pixels.groupingBy { it }.eachCount().maxBy { it.value }.key

        assertEquals(WipePalette.badgeSurface, fill)
        assertEquals(WipePalette.badgeText, pixels.minBy { it.luminance() })
    }

    @Test
    fun actionRows_areDrawnInWhite() {
        composeRule.setContent { AirgateTheme { WipeScreen(live = true) } }

        listOf(
            "Factory reset that erases all data in internal storage",
            "Dhizuku device admin policy enforcement",
            "User Profile & Master encryption keys purged"
        ).forEach { row ->
            assertEquals(row, WipePalette.headline, drawnPixels(row).maxBy { it.luminance() })
        }
    }

    @Test
    fun largeFont_nothingIsClipped() {
        composeRule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                AirgateTheme { WipeScreen(live = true) }
            }
        }

        listOf("Reset Threat Score", "0 / 3 pts", "LIVE WIPE MODE").forEach {
            assertFalse("\"$it\" is clipped", layoutOf(it).didOverflowHeight)
        }
        assertEquals("the score wraps", 1, layoutOf("0 / 3 pts").lineCount)
        assertWholeWords("FACTORY RESET PENDING")
    }

    @Test
    fun largeFont_on360dp_theScoreDoesNotBreakItsLabel() = assertMeterKeepsWords(score = 10)

    @Test
    @Config(qualifiers = "w320dp-h740dp-xxhdpi")
    fun largeFont_on320dp_theScoreDoesNotBreakItsLabel() = assertMeterKeepsWords(score = 3)

    /** The meter at 200 % font, inside the wipe screen's side padding. */
    private fun assertMeterKeepsWords(score: Int) {
        composeRule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                AirgateTheme {
                    Box(Modifier.padding(horizontal = 24.dp)) {
                        ThreatScoreMeter(streak = score, threshold = score, progress = 1f)
                    }
                }
            }
        }

        assertWholeWords("THREAT SCORE")
        assertEquals("the score wraps", 1, layoutOf("$score / $score pts").lineCount)
    }

    private fun assertWholeWords(text: String) {
        val layout = layoutOf(text)
        (0 until layout.lineCount - 1).forEach { line ->
            val end = layout.getLineEnd(line)
            assertTrue(
                "\"$text\" breaks a word after \"${text.substring(0, end)}\"",
                text[end - 1].isWhitespace() || text[end].isWhitespace()
            )
        }
    }

    private fun layoutOf(text: String): TextLayoutResult {
        val layouts = mutableListOf<TextLayoutResult>()
        composeRule.onNodeWithText(text, useUnmergedTree = true)
            .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
        return layouts.single()
    }

    private fun drawnPixels(text: String): List<Color> {
        val node = composeRule.onNodeWithText(text, useUnmergedTree = true)
        node.performScrollTo()
        val image = node.captureToImage().toPixelMap()
        return (0 until image.width).flatMap { x -> (0 until image.height).map { y -> image[x, y] } }
    }

    /** 55 dp above the centre: on the resting pulse ring, outside the 92 dp beacon. */
    private fun pixelOnThePulseRing(animatorScale: Float): Color {
        setAnimatorDurationScale(animatorScale)
        composeRule.setContent { Box(Modifier.testTag("beacon").background(Color.Black)) { WipeBeacon() } }
        val image = composeRule.onNodeWithTag("beacon").captureToImage().toPixelMap()
        // xxhdpi: 3 px to the dp.
        return image[image.width / 2, image.height / 2 - 55 * 3]
    }

    private fun bars(): WindowInsetsControllerCompat =
        composeRule.activity.window.let { WindowCompat.getInsetsController(it, it.decorView) }

    @androidx.compose.runtime.Composable
    private fun WipeScreen(live: Boolean, includeFrp: Boolean = false) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val repository = androidx.compose.runtime.remember {
            SecurityStateRepository(context.getSharedPreferences("clear_air_wipe_test", Context.MODE_PRIVATE))
                .apply { saveConfig(AppConfig(dryRunMode = !live, includeFRPData = includeFrp)) }
        }
        SimulatedWipeScreen(repository = repository, onResetStreakRequested = {})
    }

    /** What "Remove animations" sets; the setter is hidden from the SDK. */
    private fun setAnimatorDurationScale(scale: Float) {
        ValueAnimator::class.java.getMethod("setDurationScale", Float::class.javaPrimitiveType).invoke(null, scale)
    }
}