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

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.policy.ShieldLayerStatus
import com.airgate.ui.screens.ProtectionLayers
import com.airgate.ui.theme.AirgateTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * At 200 % font on the small phone of the frames, a status pill never squeezes a row
 * title until a word breaks in the middle.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp-xhdpi")
class ClearAirLargeFontTest {

    @get:Rule
    val composeRule = createComposeRule()

    // The longest status word takes the most room from the title.
    private val layers = List(3) { ShieldLayerStatus("Dhizuku Device Owner", "Subtitle", "Unavailable", false) }

    @Test
    fun homeShieldRows_keepWordsWhole() {
        val titles = listOf("Dhizuku Device Owner", "Wireless Transceiver Blockade", "USB & ADB Guard")
        // The dashboard's 20 dp gutter.
        show {
            Box(Modifier.padding(horizontal = 20.dp)) {
                ShieldStatusCard(layers.mapIndexed { index, layer -> layer.copy(title = titles[index]) })
            }
        }

        titles.forEach(::assertWholeWords)
    }

    @Test
    fun guideLayerRows_keepWordsWhole() {
        show { ProtectionLayers(layers, networkMonitored = false) }

        listOf("Network & Connectivity", "Wireless Transceiver Blockade", "USB & ADB Prevention", "Self-Defense Audit")
            .forEach(::assertWholeWords)
    }

    private fun show(content: @Composable () -> Unit) {
        composeRule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale = 2f)) {
                AirgateTheme { Surface(color = MaterialTheme.colorScheme.background, content = content) }
            }
        }
    }

    private fun assertWholeWords(title: String) {
        val layouts = mutableListOf<TextLayoutResult>()
        composeRule.onNodeWithText(title, useUnmergedTree = true)
            .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
        val layout = layouts.single()

        (0 until layout.lineCount - 1).forEach { line ->
            val end = layout.getLineEnd(line)
            assertTrue(
                "\"$title\" breaks a word after \"${title.substring(0, end)}\"",
                title[end - 1].isWhitespace() || title[end - 1] == '-' || title[end].isWhitespace()
            )
        }
    }
}
