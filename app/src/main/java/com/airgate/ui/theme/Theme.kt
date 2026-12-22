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

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import com.airgate.R

// Clear Air: design/approved/2026-12-22-clear-air/spec.md.

/** The Clear Air colour tokens of one theme (spec.md, "Tokens"). */
private class Palette(
    val paper: Color,
    val island: Color,
    val raised: Color,
    val hairline: Color,
    val ink: Color,
    val ink2: Color,
    val ink3: Color,
    val edge: Color,
    val primary: Color,
    val onPrimary: Color,
    val sparkText: Color,
    val sparkWash: Color,
    val vault: Color,
    val vaultWash: Color,
    val rose: Color,
    val roseWash: Color,
    val onRose: Color,
    val scrim: Color,
    val scrimAlpha: Float
)

private val Day = Palette(
    paper = Color(0xFFFBF6EC),
    island = Color(0xFFFFFDF8),
    raised = Color(0xFFF2ECE0),
    hairline = Color(0xFFE6DDCC),
    ink = Color(0xFF2B2530),
    ink2 = Color(0xFF665E6B),
    ink3 = Color(0xFF8E8692),
    edge = Color(0xFF8B838F),
    primary = Color(0xFF2B2530),
    onPrimary = Color(0xFFFBF6EC),
    sparkText = Color(0xFF94500C),
    sparkWash = Color(0xFFFAE8D2),
    vault = Color(0xFF2A56A8),
    vaultWash = Color(0xFFE6EAF2),
    rose = Color(0xFFB3261E),
    roseWash = Color(0xFFF8E1DE),
    onRose = Color(0xFFFFFDF8),
    scrim = Color(0xFF2B2530),
    scrimAlpha = 0.34f
)

private val Night = Palette(
    paper = Color(0xFF151317),
    island = Color(0xFF1F1C22),
    raised = Color(0xFF2A262E),
    hairline = Color(0xFF36313B),
    ink = Color(0xFFF5EFE4),
    ink2 = Color(0xFFABA3AE),
    ink3 = Color(0xFF8A828D),
    edge = Color(0xFF8A828D),
    primary = Color(0xFFFBF6EC),
    onPrimary = Color(0xFF2B2530),
    sparkText = Color(0xFFF2A14A),
    sparkWash = Color(0xFF382A1F),
    vault = Color(0xFF8DBBFF),
    vaultWash = Color(0xFF232B3B),
    rose = Color(0xFFFF8A80),
    roseWash = Color(0xFF3A1F22),
    onRose = Color(0xFF2B2530),
    scrim = Color(0xFF050406),
    scrimAlpha = 0.58f
)

private val Spark = Color(0xFFF2A14A)

/** Every slot from a token (spec.md, "Colour slots"): none keeps a Material baseline value. */
private fun Palette.colorScheme(): ColorScheme = lightColorScheme(
    primary = primary,
    onPrimary = onPrimary,
    primaryContainer = raised,
    onPrimaryContainer = ink,
    inversePrimary = onPrimary,
    secondary = vault,
    onSecondary = onRose,
    secondaryContainer = vaultWash,
    onSecondaryContainer = vault,
    tertiary = sparkText,
    onTertiary = onRose,
    tertiaryContainer = sparkWash,
    onTertiaryContainer = sparkText,
    background = paper,
    onBackground = ink,
    surface = island,
    onSurface = ink,
    surfaceVariant = raised,
    onSurfaceVariant = ink2,
    surfaceTint = island,
    inverseSurface = primary,
    inverseOnSurface = onPrimary,
    error = rose,
    onError = onRose,
    errorContainer = roseWash,
    onErrorContainer = rose,
    outline = edge,
    outlineVariant = hairline,
    scrim = scrim,
    surfaceBright = island,
    surfaceDim = raised,
    surfaceContainer = paper,
    surfaceContainerHigh = island,
    surfaceContainerHighest = raised,
    surfaceContainerLow = island,
    surfaceContainerLowest = island,
    primaryFixed = raised,
    primaryFixedDim = raised,
    onPrimaryFixed = ink,
    onPrimaryFixedVariant = ink2,
    secondaryFixed = vaultWash,
    secondaryFixedDim = vaultWash,
    onSecondaryFixed = vault,
    onSecondaryFixedVariant = vault,
    tertiaryFixed = sparkWash,
    tertiaryFixedDim = sparkWash,
    onTertiaryFixed = sparkText,
    onTertiaryFixedVariant = sparkText
)

/** Tokens that have no [ColorScheme] slot; read them as `MaterialTheme.clearAir`. */
@Immutable
data class ClearAirColors(val ink3: Color, val spark: Color, val scrim: Color)

private fun Palette.extraColors() = ClearAirColors(ink3 = ink3, spark = Spark, scrim = scrim.copy(alpha = scrimAlpha))

private val LocalClearAirColors = staticCompositionLocalOf { Day.extraColors() }

val MaterialTheme.clearAir: ClearAirColors
    @Composable
    @ReadOnlyComposable
    get() = LocalClearAirColors.current

/** The status colour of a threat score: vault at 0, sparkText below the threshold, rose at it or while wiping. */
fun ColorScheme.scoreColor(score: Int, threshold: Int, wiping: Boolean = false): Color = when {
    wiping || score >= threshold -> error
    score > 0 -> tertiary
    else -> secondary
}

/** One instance per weight of a bundled variable font, so a requested weight is drawn, not synthesized. */
@OptIn(ExperimentalTextApi::class)
private fun variableFamily(resId: Int, weights: List<Int>, vararg axes: FontVariation.Setting) = FontFamily(
    weights.map { weight ->
        Font(
            resId = resId,
            weight = FontWeight(weight),
            variationSettings = FontVariation.Settings(FontVariation.weight(weight), *axes)
        )
    }
)

private val TextWeights = listOf(400, 500, 600, 700)

@OptIn(ExperimentalTextApi::class)
private val ArchivoWide = variableFamily(R.font.archivo_variable, TextWeights, FontVariation.width(114f))

@OptIn(ExperimentalTextApi::class)
private val Archivo = variableFamily(R.font.archivo_variable, TextWeights, FontVariation.width(92f))

private val JetBrainsMono = variableFamily(R.font.jetbrains_mono_variable, listOf(300) + TextWeights)

private fun style(
    family: FontFamily,
    weight: Int,
    size: TextUnit,
    line: TextUnit,
    tracking: TextUnit = 0.sp
) = TextStyle(
    fontFamily = family,
    fontWeight = FontWeight(weight),
    fontSize = size,
    lineHeight = line,
    letterSpacing = tracking,
    // Keep the spec line height on the first and last line too; Compose trims it by default.
    lineHeightStyle = LineHeightStyle(LineHeightStyle.Alignment.Center, LineHeightStyle.Trim.None)
)

/** The type scale (spec.md, "Type"). Eyebrow text is upper-cased by its component. */
object ClearAirType {
    val display = style(ArchivoWide, 700, 30.sp, 34.sp, (-0.03).em)
    val titleL = style(ArchivoWide, 700, 20.sp, 25.sp, (-0.02).em)
    val rowTitle = style(ArchivoWide, 600, 15.sp, 20.sp)
    val button = style(ArchivoWide, 600, 15.5.sp, 20.sp)
    val body = style(Archivo, 400, 15.sp, 22.sp)
    val small = style(Archivo, 400, 13.sp, 18.sp)
    val label = style(Archivo, 600, 13.sp, 18.sp)
    val tab = style(Archivo, 600, 11.sp, 13.sp)
    val eyebrow = style(Archivo, 600, 11.sp, 14.sp, 0.09.em)
    val meta = style(JetBrainsMono, 500, 12.sp, 16.sp)
    val value = style(JetBrainsMono, 600, 15.sp, 20.sp)
    val score = style(JetBrainsMono, 300, 52.sp, 56.sp, (-0.04).em)
    val input = style(JetBrainsMono, 400, 15.sp, 24.sp)
}

private val ClearAirTypography = with(Typography()) {
    copy(
        displayLarge = displayLarge.merge(ClearAirType.display),
        displayMedium = displayMedium.merge(ClearAirType.display),
        displaySmall = displaySmall.merge(ClearAirType.display),
        headlineLarge = headlineLarge.merge(ClearAirType.display),
        headlineMedium = headlineMedium.merge(ClearAirType.display),
        headlineSmall = headlineSmall.merge(ClearAirType.titleL),
        titleLarge = titleLarge.merge(ClearAirType.titleL),
        titleMedium = titleMedium.merge(ClearAirType.rowTitle),
        titleSmall = titleSmall.merge(ClearAirType.rowTitle),
        bodyLarge = bodyLarge.merge(ClearAirType.body),
        bodyMedium = bodyMedium.merge(ClearAirType.body),
        bodySmall = bodySmall.merge(ClearAirType.small),
        labelLarge = labelLarge.merge(ClearAirType.button),
        labelMedium = labelMedium.merge(ClearAirType.label),
        labelSmall = labelSmall.merge(ClearAirType.tab)
    )
}

/** Radii (spec.md, "Space, shape, size"): field and note 16, brand tile 12, island 24, dialog 28. */
private val ClearAirShapes = Shapes(
    extraSmall = RoundedCornerShape(16.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

// Full-screen destructive wipe surfaces. Intentionally deep crimson in both light
// and dark modes so the emergency state is unmistakable. The palette is built
// around a terminal/console framing: a near-black crimson log panel, amber warning
// beacon, and monospace log text on a crimson gradient backdrop.
object WipePalette {
    val backdropTop = Color(0xFF7F1D1D)   // full-screen gradient top
    val backdropBottom = Color(0xFF4A0E0E)// full-screen gradient bottom
    val container = Color(0xFF991B1B)     // main content container
    val containerDeep = Color(0xFF2A0707) // terminal / log panel background
    val panelBorder = Color(0xFFFCA5A5).copy(alpha = 0.28f)
    val badgeSurface = Color(0xFFFEF2F2)  // "DRY-RUN SIMULATION MODE" badge
    val badgeText = Color(0xFF991B1B)
    val bodyText = Color(0xFFFCA5A5)      // muted body copy
    val detailText = Color(0xFFFECACA)    // destructive-action list copy
    val terminalText = Color(0xFFFECACA)  // monospace log text
    val prompt = Color(0xFFFDA4AF)        // monospace prompt (">") color
    val beacon = Color(0xFFFBBF24)        // amber warning beacon accent
    val headline = Color.White
    val actionSurface = Color.White       // primary action button
    val actionText = Color(0xFF7F1D1D)
}

/**
 * App theme. By default the app renders in the Clear Air colours. The "Use
 * System Colors" toggle in Settings opts into Material You dynamic color
 * (Android 12+): the palette then follows the device theme (wallpaper/system
 * accent). Type and shapes are Clear Air either way.
 */
@Composable
fun AirgateTheme(
    useSystemColors: Boolean = false,
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    // dynamicLightColorScheme/dynamicDarkColorScheme read many system resources and
    // are comparatively expensive; the root recomposes on every navigation, so cache
    // the result and only rebuild when the theme inputs actually change.
    val context = LocalContext.current
    val (colors, extraColors) = remember(darkTheme, useSystemColors, context) {
        if (useSystemColors && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val dynamic = if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
            dynamic.copy(surfaceTint = dynamic.surface) to
                ClearAirColors(ink3 = dynamic.outline, spark = dynamic.tertiary, scrim = dynamic.scrim)
        } else {
            val palette = if (darkTheme) Night else Day
            palette.colorScheme() to palette.extraColors()
        }
    }

    CompositionLocalProvider(LocalClearAirColors provides extraColors) {
        MaterialTheme(
            colorScheme = colors,
            typography = ClearAirTypography,
            shapes = ClearAirShapes,
            content = content
        )
    }
}
