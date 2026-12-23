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

import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.policy.ShieldLayerStatus
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/** No harness button label or title of a row with a pill ends a line inside a word. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirRowWordsTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    private val buttons = listOf("Wi-Fi (+1)", "Bluetooth (+1)", "USB (+1)")

    /** Every title [com.airgate.ui.components.TitleAndPill] lays out. */
    private val rowTitles = listOf(
        "Dhizuku Access", "Display over other apps", "Notifications", "Bluetooth detection", "Exact alarms",
        "Battery optimization", "Threat Limit (wipeThreshold)", "Alarms Per Breach", "Notification Tail Gap",
        "Pre-Wipe Grace Window", "Safety Net Check Cadence", "Clock Skew Tolerance"
    )

    private val failures = mutableListOf<String>()

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun settingsButtonsAndRowTitlesKeepTheirWords() = forEachScreenAndScale { case, _ ->
        val repository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto())
        show({ SettingsScreen(repository, {}, {}, false, {}) }) {
            // The USB button has a line to itself, so it is as wide as a whole row.
            val row = composeRule.onNode(hasText("USB (+1)") and hasClickAction()).fetchSemanticsNode().size.width
            cutWords(case, buttons + rowTitles, row)
        }
    }

    @Test
    fun guideLayerTitlesKeepTheirWords() = forEachScreenAndScale { case, row ->
        // "Unavailable" is the widest status a layer reports.
        val layers = List(3) { ShieldLayerStatus("", "", "Unavailable", false) }
        show({ ProtectionLayers(layers, networkMonitored = true) }) {
            cutWords(case, listOf("Network & Connectivity", "Wireless Transceiver Blockade", "USB & ADB Prevention", "Self-Defense Audit"), row)
        }
    }

    /** Runs [check] at every screen and font size, with the width in px of a card's row on a screen of that width. */
    private fun forEachScreenAndScale(check: (case: String, rowPx: Int) -> Unit) {
        for ((width, height) in listOf(320 to 640, 360 to 740, 411 to 891)) {
            for (scale in listOf(1f, 1.3f, 1.5f, 1.8f, 2f)) {
                RuntimeEnvironment.setQualifiers("w${width}dp-h${height}dp-xhdpi")
                RuntimeEnvironment.setFontScale(scale)
                // 20 dp of screen padding and 16 dp of card padding on each side; xhdpi is 2 px per dp.
                check("w${width}dp x$scale", (width - 72) * 2)
            }
        }
        assertEquals("", failures.joinToString("\n"))
    }

    private fun show(content: @Composable () -> Unit, check: () -> Unit) {
        ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.setContent {
                    AirgateTheme { Surface(color = MaterialTheme.colorScheme.background) { content() } }
                }
            }
            composeRule.waitForIdle()
            check()
        }
    }

    private fun cutWords(case: String, texts: List<String>, rowPx: Int) {
        texts.forEach { text ->
            val nodes = composeRule.onAllNodes(hasText(text), useUnmergedTree = true).fetchSemanticsNodes()
            check(nodes.isNotEmpty()) { "$case: no '$text'" }
            nodes.forEach { node -> cutWords(node, rowPx).forEach { failures += "$case: $it" } }
        }
    }

    /** The lines of [node] that end inside a word which would fit in a line [rowPx] wide. */
    private fun cutWords(node: SemanticsNode, rowPx: Int): List<String> {
        val results = mutableListOf<TextLayoutResult>()
        node.config[SemanticsActions.GetTextLayoutResult].action!!.invoke(results)
        val layout = results.single()
        val input = layout.layoutInput
        val text = input.text.text
        val measurer = TextMeasurer(input.fontFamilyResolver, input.density, input.layoutDirection)
        return (0 until layout.lineCount - 1).mapNotNull { line ->
            val end = layout.getLineEnd(line)
            val inside = !text[end - 1].isWhitespace() && !text[end].isWhitespace() && text[end - 1] != '-'
            val word = text.substring(text.lastIndexOf(' ', end - 1) + 1).substringBefore(' ')
            if (inside && measurer.measure(word, input.style, softWrap = false).size.width <= rowPx) {
                "${text.substring(0, end)}|${text.substring(end)}"
            } else {
                null
            }
        }
    }
}
