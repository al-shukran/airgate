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

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.screens.DashboardScreen
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.hypot

/** The line under the score on Home stays inside the ring at large fonts, clear of the digits. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w320dp-h740dp-xxhdpi")
class DashboardDialLargeFontTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    private var scenario: ActivityScenario<ComponentActivity>? = null

    @After
    fun closeActivity() {
        scenario?.close()
    }

    @Test
    fun theLargestThresholdStaysInsideTheRing() = assertLabelInsideTheRing(2f)

    @Test
    fun theLargestThresholdStaysInsideTheRingAt150Percent() = assertLabelInsideTheRing(1.5f)

    @Test
    fun theLargestThresholdStaysInsideTheRingAt130Percent() = assertLabelInsideTheRing(1.3f)

    /** Compose scales fonts itself, so an older Android must hold the label too. */
    @Test
    @Config(sdk = [33])
    fun theLargestThresholdStaysInsideTheRingOnAndroid13() = assertLabelInsideTheRing(2f)

    private fun assertLabelInsideTheRing(fontScale: Float) {
        RuntimeEnvironment.setFontScale(fontScale)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val repository = SecurityStateRepository(context.getSharedPreferences("dial_large_font_test", Context.MODE_PRIVATE))
        repository.saveConfig(AppConfig(wipeThreshold = AppConfig.MAX_WIPE_THRESHOLD))
        var density = 0f
        val launched = ActivityScenario.launch(ComponentActivity::class.java)
        scenario = launched
        launched.onActivity { activity ->
            density = activity.resources.displayMetrics.density
            activity.setContent {
                AirgateTheme {
                    DashboardScreen(repository = repository, onNavigateToBreaches = {}, onClearStreakRequested = {})
                }
            }
        }

        val label = composeRule
            .onNodeWithText("of ${AppConfig.MAX_WIPE_THRESHOLD} points", useUnmergedTree = true)
            .fetchSemanticsNode()
        val dial = label.parent!!.boundsInRoot
        assertEquals("the label's parent is the dial", 168 * density, dial.width, 1f)

        // Inside the 10 dp stroke of the 168 dp ring.
        val radius = (168 / 2 - 10) * density
        val bounds = label.boundsInRoot
        listOf(bounds.topLeft, bounds.topRight, bounds.bottomLeft, bounds.bottomRight).forEach { corner ->
            val distance = hypot(corner.x - dial.center.x, corner.y - dial.center.y)
            assertTrue("label $bounds in dial $dial: a corner is $distance px from the centre, the ring starts at $radius", distance <= radius)
        }

        val score = composeRule.onNodeWithText("0", useUnmergedTree = true).fetchSemanticsNode()
        val layouts = mutableListOf<TextLayoutResult>()
        score.config[SemanticsActions.GetTextLayoutResult].action!!.invoke(layouts)
        val baseline = score.boundsInRoot.top + layouts.single().firstBaseline
        assertTrue("the label at ${bounds.top} covers the digits, which stand on $baseline", bounds.top >= baseline - 1f)
    }
}
