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

package com.airgate.ui.theme

import android.content.Context
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFontFamilyResolver
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/** The theme against design/approved/2026-12-22-clear-air/spec.md: colours, status mapping and bundled assets. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirThemeTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class Slot(val name: String, val read: (ColorScheme) -> Color, val day: Long, val night: Long)

    private class Themed(val scheme: ColorScheme, val extra: ClearAirColors)

    /** The "Colour slots" table of the spec. */
    private val slots = listOf(
        Slot("primary", ColorScheme::primary, 0xFF2B2530, 0xFFFBF6EC),
        Slot("onPrimary", ColorScheme::onPrimary, 0xFFFBF6EC, 0xFF2B2530),
        Slot("primaryContainer", ColorScheme::primaryContainer, 0xFFF2ECE0, 0xFF2A262E),
        Slot("onPrimaryContainer", ColorScheme::onPrimaryContainer, 0xFF2B2530, 0xFFF5EFE4),
        Slot("inversePrimary", ColorScheme::inversePrimary, 0xFFFBF6EC, 0xFF2B2530),
        Slot("secondary", ColorScheme::secondary, 0xFF2A56A8, 0xFF8DBBFF),
        Slot("onSecondary", ColorScheme::onSecondary, 0xFFFFFDF8, 0xFF2B2530),
        Slot("secondaryContainer", ColorScheme::secondaryContainer, 0xFFE6EAF2, 0xFF232B3B),
        Slot("onSecondaryContainer", ColorScheme::onSecondaryContainer, 0xFF2A56A8, 0xFF8DBBFF),
        Slot("tertiary", ColorScheme::tertiary, 0xFF94500C, 0xFFF2A14A),
        Slot("onTertiary", ColorScheme::onTertiary, 0xFFFFFDF8, 0xFF2B2530),
        Slot("tertiaryContainer", ColorScheme::tertiaryContainer, 0xFFFAE8D2, 0xFF382A1F),
        Slot("onTertiaryContainer", ColorScheme::onTertiaryContainer, 0xFF94500C, 0xFFF2A14A),
        Slot("background", ColorScheme::background, 0xFFFBF6EC, 0xFF151317),
        Slot("onBackground", ColorScheme::onBackground, 0xFF2B2530, 0xFFF5EFE4),
        Slot("surface", ColorScheme::surface, 0xFFFFFDF8, 0xFF1F1C22),
        Slot("onSurface", ColorScheme::onSurface, 0xFF2B2530, 0xFFF5EFE4),
        Slot("surfaceVariant", ColorScheme::surfaceVariant, 0xFFF2ECE0, 0xFF2A262E),
        Slot("onSurfaceVariant", ColorScheme::onSurfaceVariant, 0xFF665E6B, 0xFFABA3AE),
        Slot("surfaceTint", ColorScheme::surfaceTint, 0xFFFFFDF8, 0xFF1F1C22),
        Slot("inverseSurface", ColorScheme::inverseSurface, 0xFF2B2530, 0xFFFBF6EC),
        Slot("inverseOnSurface", ColorScheme::inverseOnSurface, 0xFFFBF6EC, 0xFF2B2530),
        Slot("error", ColorScheme::error, 0xFFB3261E, 0xFFFF8A80),
        Slot("onError", ColorScheme::onError, 0xFFFFFDF8, 0xFF2B2530),
        Slot("errorContainer", ColorScheme::errorContainer, 0xFFF8E1DE, 0xFF3A1F22),
        Slot("onErrorContainer", ColorScheme::onErrorContainer, 0xFFB3261E, 0xFFFF8A80),
        Slot("outline", ColorScheme::outline, 0xFF8B838F, 0xFF8A828D),
        Slot("outlineVariant", ColorScheme::outlineVariant, 0xFFE6DDCC, 0xFF36313B),
        Slot("scrim", ColorScheme::scrim, 0xFF2B2530, 0xFF050406),
        Slot("surfaceBright", ColorScheme::surfaceBright, 0xFFFFFDF8, 0xFF1F1C22),
        Slot("surfaceDim", ColorScheme::surfaceDim, 0xFFF2ECE0, 0xFF2A262E),
        Slot("surfaceContainer", ColorScheme::surfaceContainer, 0xFFFBF6EC, 0xFF151317),
        Slot("surfaceContainerHigh", ColorScheme::surfaceContainerHigh, 0xFFFFFDF8, 0xFF1F1C22),
        Slot("surfaceContainerHighest", ColorScheme::surfaceContainerHighest, 0xFFF2ECE0, 0xFF2A262E),
        Slot("surfaceContainerLow", ColorScheme::surfaceContainerLow, 0xFFFFFDF8, 0xFF1F1C22),
        Slot("surfaceContainerLowest", ColorScheme::surfaceContainerLowest, 0xFFFFFDF8, 0xFF1F1C22),
        Slot("primaryFixed", ColorScheme::primaryFixed, 0xFFF2ECE0, 0xFF2A262E),
        Slot("primaryFixedDim", ColorScheme::primaryFixedDim, 0xFFF2ECE0, 0xFF2A262E),
        Slot("onPrimaryFixed", ColorScheme::onPrimaryFixed, 0xFF2B2530, 0xFFF5EFE4),
        Slot("onPrimaryFixedVariant", ColorScheme::onPrimaryFixedVariant, 0xFF665E6B, 0xFFABA3AE),
        Slot("secondaryFixed", ColorScheme::secondaryFixed, 0xFFE6EAF2, 0xFF232B3B),
        Slot("secondaryFixedDim", ColorScheme::secondaryFixedDim, 0xFFE6EAF2, 0xFF232B3B),
        Slot("onSecondaryFixed", ColorScheme::onSecondaryFixed, 0xFF2A56A8, 0xFF8DBBFF),
        Slot("onSecondaryFixedVariant", ColorScheme::onSecondaryFixedVariant, 0xFF2A56A8, 0xFF8DBBFF),
        Slot("tertiaryFixed", ColorScheme::tertiaryFixed, 0xFFFAE8D2, 0xFF382A1F),
        Slot("tertiaryFixedDim", ColorScheme::tertiaryFixedDim, 0xFFFAE8D2, 0xFF382A1F),
        Slot("onTertiaryFixed", ColorScheme::onTertiaryFixed, 0xFF94500C, 0xFFF2A14A),
        Slot("onTertiaryFixedVariant", ColorScheme::onTertiaryFixedVariant, 0xFF94500C, 0xFFF2A14A)
    )

    private fun themes(useSystemColors: Boolean): Pair<Themed, Themed> {
        lateinit var day: Themed
        lateinit var night: Themed
        composeRule.setContent {
            AirgateTheme(useSystemColors = useSystemColors, darkTheme = false) {
                day = Themed(MaterialTheme.colorScheme, MaterialTheme.clearAir)
            }
            AirgateTheme(useSystemColors = useSystemColors, darkTheme = true) {
                night = Themed(MaterialTheme.colorScheme, MaterialTheme.clearAir)
            }
        }
        composeRule.waitForIdle()
        return day to night
    }

    @Test
    fun everyColourSlot_hasItsTokenInDayAndNight() {
        val (day, night) = themes(useSystemColors = false)

        // A colour getter compiles to a long-returning JVM method: a slot added by a
        // Material upgrade shows up here before it can draw a baseline colour.
        val declared = ColorScheme::class.java.declaredMethods
            .filter { it.parameterCount == 0 && it.returnType == Long::class.javaPrimitiveType }
            .map { it.name.removePrefix("get").substringBefore('-').replaceFirstChar(Char::lowercase) }
        assertEquals(slots.map { it.name }.sorted(), declared.sorted())

        slots.forEach {
            assertEquals("day ${it.name}", Color(it.day), it.read(day.scheme))
            assertEquals("night ${it.name}", Color(it.night), it.read(night.scheme))
        }
    }

    @Test
    fun tokensWithoutASlot_areExposed() {
        val (day, night) = themes(useSystemColors = false)

        assertEquals(
            ClearAirColors(Color(0xFF8E8692), Color(0xFFF2A14A), Color(0xFF2B2530).copy(alpha = 0.34f)),
            day.extra
        )
        assertEquals(
            ClearAirColors(Color(0xFF8A828D), Color(0xFFF2A14A), Color(0xFF050406).copy(alpha = 0.58f)),
            night.extra
        )
    }

    @Test
    fun systemColors_keepTheDynamicScheme() {
        val (day, night) = themes(useSystemColors = true)

        listOf(day, night).forEach {
            assertEquals(it.scheme.surface, it.scheme.surfaceTint)
            assertEquals(ClearAirColors(it.scheme.outline, it.scheme.tertiary, it.scheme.scrim), it.extra)
        }
        assertNotEquals(Color(0xFF2B2530), day.scheme.primary)
        assertNotEquals(Color(0xFFFBF6EC), night.scheme.primary)
    }

    @Test
    fun scoreColour_followsTheScore() {
        val (day, night) = themes(useSystemColors = false)
        val threshold = 3

        listOf(day.scheme, night.scheme).forEach {
            val vault = it.secondary
            val sparkText = it.tertiary
            val rose = it.error
            assertEquals(vault, it.scoreColor(0, threshold))
            assertEquals(sparkText, it.scoreColor(1, threshold))
            assertEquals(sparkText, it.scoreColor(threshold - 1, threshold))
            assertEquals(rose, it.scoreColor(threshold, threshold))
            assertEquals(rose, it.scoreColor(0, threshold, wiping = true))
        }
        assertEquals(Color(0xFF2A56A8), day.scheme.scoreColor(0, threshold))
    }

    @Test
    fun fontsLicencesAndIcons_shipInTheApp() {
        val styles = with(ClearAirType) {
            listOf(display, titleL, rowTitle, button, body, small, label, tab, eyebrow, meta, value, score, input)
        }
        composeRule.setContent {
            val resolver = LocalFontFamilyResolver.current
            styles.forEach { resolver.resolve(it.fontFamily, it.fontWeight!!).value }
        }
        composeRule.waitForIdle()

        val context = ApplicationProvider.getApplicationContext<Context>()
        assertEquals(
            listOf("OFL-Archivo.txt", "OFL-JetBrainsMono.txt"),
            context.assets.list("licenses")!!.sorted()
        )
        listOf(
            R.drawable.ic_alert, R.drawable.ic_back, R.drawable.ic_check, R.drawable.ic_down, R.drawable.ic_gear,
            R.drawable.ic_home, R.drawable.ic_lock, R.drawable.ic_lockreset, R.drawable.ic_plane,
            R.drawable.ic_search, R.drawable.ic_shield, R.drawable.ic_shieldbang, R.drawable.ic_up,
            R.drawable.ic_usb, R.drawable.ic_warn, R.drawable.ic_wifi, R.drawable.ic_x
        ).forEach { assertNotNull(context.getDrawable(it)) }
    }
}
