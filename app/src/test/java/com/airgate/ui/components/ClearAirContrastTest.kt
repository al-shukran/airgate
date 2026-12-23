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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.ScoringGroup
import com.airgate.domain.model.SecurityState
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.screens.DashboardScreen
import com.airgate.ui.screens.ViolationGuideContent
import com.airgate.ui.theme.AirgateTheme
import com.airgate.ui.theme.clearAir
import com.airgate.ui.theme.scoreColor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Texts that were dimmed with alpha or tinted with their own colour reach the spec's
 * 4.5:1, and the spent streak capsule draws the spec's disabled colours, all measured
 * on the drawn pixels.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
// Dense enough for glyph strokes to have fully inked pixels.
@Config(qualifiers = "w411dp-h891dp-xxhdpi")
class ClearAirContrastTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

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

    @Test
    fun inactiveCategory_day() = assertReadable(REASON, "3×", dark = false) { InactiveCategory() }

    @Test
    fun inactiveCategory_night() = assertReadable(REASON, "3×", dark = true) { InactiveCategory() }

    @Test
    fun guideNote_day() = assertReadable(NOTE, dark = false) { GuideRow() }

    @Test
    fun guideNote_night() = assertReadable(NOTE, dark = true) { GuideRow() }

    @Test
    fun guideSearchHintAndFooter_day() =
        assertReadable("Search violations", "A wipe starts when", dark = false, scrolls = true) { ViolationGuideContent() }

    @Test
    fun guideSearchHintAndFooter_night() =
        assertReadable("Search violations", "A wipe starts when", dark = true, scrolls = true) { ViolationGuideContent() }

    @Test
    fun spentStreakButton_day() = assertDisabledCapsule(dark = false)

    @Test
    fun spentStreakButton_night() = assertDisabledCapsule(dark = true)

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

    @Composable
    private fun InactiveCategory() = ViolationGroupCard(
        group = ScoringGroup.WIRELESS,
        entries = mapOf(ViolationType.VALIDATED_NETWORK to 3).entries.toList(),
        repository = repository().apply { recordVtReason(ViolationType.VALIDATED_NETWORK, REASON) },
        active = false,
        statusColor = MaterialTheme.colorScheme.scoreColor(0, 3),
        pointTone = PillTone.Confirmed
    )

    @Composable
    private fun GuideRow() = ViolationGuideItem(
        ViolationGuideInfo(ViolationType.USB_HOST_LINK, "a USB device enumerates", true, true, NOTE)
    )

    @Composable
    private fun Home() =
        DashboardScreen(repository = repository(), onNavigateToBreaches = {}, onClearStreakRequested = {})

    private fun repository(): SecurityStateRepository {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefs = context.getSharedPreferences("clear_air_contrast_test", Context.MODE_PRIVATE)
        return SecurityStateRepository(prefs)
    }

    private fun assertReadable(
        vararg texts: String,
        dark: Boolean,
        scrolls: Boolean = false,
        content: @Composable () -> Unit
    ) {
        show(dark, content)
        texts.forEach { text ->
            val (fill, ink) = drawnColours(text, scrolls)
            val contrast = contrast(ink, fill)

            assertTrue("\"$text\" is $contrast:1", contrast >= 4.5f)
        }
    }

    /** spec.md, "Capsule": disabled is the raised fill with an ink3 label, and no alpha. */
    private fun assertDisabledCapsule(dark: Boolean) {
        var spec = Color.Unspecified to Color.Unspecified
        show(dark) {
            spec = MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.clearAir.ink3
            Home()
        }

        assertEquals(spec, drawnColours("Streak Cleared (0 pts)", scrolls = true))
    }

    private fun show(dark: Boolean, content: @Composable () -> Unit) {
        composeRule.setContent {
            AirgateTheme(darkTheme = dark) { Surface(color = MaterialTheme.colorScheme.background, content = content) }
        }
    }

    /** The fill behind a text node is its commonest colour; the ink is the colour furthest from it. */
    private fun drawnColours(text: String, scrolls: Boolean): Pair<Color, Color> {
        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithText(text, substring = true, useUnmergedTree = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
        val node = composeRule.onNodeWithText(text, substring = true, useUnmergedTree = true)
        if (scrolls) node.performScrollTo()
        val image = node.captureToImage().toPixelMap()
        val pixels = (0 until image.width).flatMap { x -> (0 until image.height).map { y -> image[x, y] } }
        val fill = pixels.groupingBy { it }.eachCount().maxBy { it.value }.key
        return fill to pixels.maxBy { contrast(it, fill) }
    }

    private fun contrast(a: Color, b: Color): Float =
        (maxOf(a.luminance(), b.luminance()) + 0.05f) / (minOf(a.luminance(), b.luminance()) + 0.05f)

    private companion object {
        const val REASON = "seen by the network monitor"
        const val NOTE = "Always enforced."
    }
}
