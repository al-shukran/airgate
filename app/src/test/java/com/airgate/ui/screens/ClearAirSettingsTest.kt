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

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.toSize
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.components.BackNavigationTopAppBar
import com.airgate.ui.components.DeveloperTestingCard
import com.airgate.ui.components.ThresholdsTimersCard
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/** The Clear Air Settings screen: its wording, its dialogs, and no clipped or broken text at 200 % font. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirSettingsTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun systemColorsRowNamesTheClearAirColors() {
        showSettings()

        composeRule.onNodeWithText("Keep Airgate's Clear Air colors, or follow the device theme colors (Android 12+).")
            .performScrollTo()
            .assertExists()
        composeRule.onNodeWithText("#0055EA", substring = true).assertDoesNotExist()
    }

    @Test
    fun resetDialogUsesTheClearAirShell() {
        showSettings()
        composeRule.onNodeWithText("Reset to factory defaults").performScrollTo().performClick()

        assertClearAirDialog("This will restore all threshold limits")
    }

    @Test
    fun dryRunDialogUsesTheClearAirShell() {
        showSettings()
        composeRule.onNodeWithTag("dry_run_switch").performScrollTo().performClick()

        assertClearAirDialog("With dry-run OFF")
    }

    @Test
    fun pinRequiredDialogUsesTheClearAirShell() {
        showSettings()
        arm()

        assertClearAirDialog("The watchdog can only be enabled after you set an Armed PIN")
    }

    @Test
    fun notificationsRequiredDialogUsesTheClearAirShell() {
        showSettings(repositoryWithPin(notificationsAllowed = false))
        arm()

        assertClearAirDialog("only be enabled while notifications and full-screen alerts are allowed")
    }

    @Test
    fun bluetoothRequiredDialogUsesTheClearAirShell() {
        showSettings(repositoryWithPin(bluetoothAllowed = false))
        arm()

        assertClearAirDialog("only be enabled while Bluetooth detection is allowed")
    }

    @Test
    fun exactAlarmsRequiredDialogUsesTheClearAirShell() {
        showSettings(repositoryWithPin(exactAlarmAllowed = false))
        arm()

        assertClearAirDialog("The precise wipe countdown depends on an exact alarm")
    }

    @Test
    @Config(qualifiers = "w360dp-h740dp-xhdpi")
    fun permissionTitlesAndPillsStayWholeAt200Percent() {
        // Every required grant missing, so five "Required" pills show.
        val repository = repositoryWithPin(notificationsAllowed = false, bluetoothAllowed = false, exactAlarmAllowed = false)
        showSettings(repository, fontScale = 2f)

        listOf(
            "Dhizuku Access", "Display over other apps", "Notifications",
            "Bluetooth detection", "Exact alarms", "Battery optimization"
        ).forEach(::assertWholeWords)
        assertEquals(
            listOf(1, 1, 1, 1, 1),
            composeRule.onAllNodesWithText("Required", useUnmergedTree = true).fetchSemanticsNodes().map { node ->
                val layouts = mutableListOf<TextLayoutResult>()
                node.config[SemanticsActions.GetTextLayoutResult].action!!.invoke(layouts)
                layouts.single().lineCount
            }
        )
    }

    @Test
    @Config(qualifiers = "w360dp-h740dp-xhdpi")
    fun graceWindowTitleKeepsItsWidthAt200Percent() {
        showInScroll(fontScale = 2f) {
            ThresholdsTimersCard(config = AppConfig(graceWindowSeconds = 0), onConfigChange = {})
        }

        assertWholeWords("Pre-Wipe Grace Window")
        val lines = layoutOf("Pre-Wipe Grace Window").lineCount
        assertTrue("the title takes $lines lines", lines <= 3)
        assertWholeWords("Immediate (0s)")
    }

    @Test
    @Config(qualifiers = "w360dp-h740dp-xhdpi")
    fun harnessButtonsKeepWordsWholeAt200Percent() {
        val repository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto())
        showInScroll(fontScale = 2f) {
            DeveloperTestingCard(
                config = AppConfig(),
                onConfigChange = {},
                context = LocalContext.current,
                repository = repository,
                onRequestDryRunDisable = {}
            )
        }

        listOf("Wi-Fi (+1)", "Bluetooth (+1)", "USB (+1)").forEach(::assertWholeWords)
    }

    @Test
    @Config(qualifiers = "w360dp-h740dp-xhdpi")
    fun resetButtonShowsItsWholeLabelAt200Percent() {
        showSettings(fontScale = 2f)
        composeRule.onNodeWithText("Reset to factory defaults").performScrollTo()

        val layout = layoutOf("Reset to factory defaults")
        assertTrue("the label must wrap for this test", layout.lineCount > 1)
        assertFalse("the label is cut off", layout.hasVisualOverflow)
    }

    /** The shared bar of Settings, Security Activity, Guide and Change PIN grows with its title. */
    @Test
    @Config(qualifiers = "w320dp-h640dp-xhdpi")
    fun backBarTitleIsNotClippedAt200Percent() {
        showBarAbove("Security Activity", fontScale = 2f)

        assertTrue("the title must wrap for this test", layoutOf("Security Activity").lineCount > 1)
        val title = composeRule.onNodeWithText("Security Activity", useUnmergedTree = true)
        val node = title.fetchSemanticsNode()
        assertEquals("the title is clipped", node.size.toSize(), node.boundsInRoot.size)
        val bounds = title.getUnclippedBoundsInRoot()
        val content = composeRule.onNodeWithText("Content").getUnclippedBoundsInRoot()
        assertTrue("the title touches the top of the bar", bounds.top >= 8.dp)
        assertTrue("the title touches the content below the bar", content.top - bounds.bottom >= 8.dp)
    }

    @Test
    fun backBarWithAOneLineTitleKeepsItsHeight() {
        showBarAbove("Guide")

        assertEquals(64.dp, composeRule.onNodeWithText("Content").getUnclippedBoundsInRoot().top)
    }

    private fun showBarAbove(title: String, fontScale: Float = 1f) = show(fontScale) {
        Column {
            BackNavigationTopAppBar(title = title, onBack = {})
            Text("Content")
        }
    }

    private fun arm() {
        composeRule.onNodeWithTag("enable_watchdog_switch").performScrollTo().performClick()
    }

    /** The shared dialog shell scrolls its body and dims the window behind it by the day amount. */
    private fun assertClearAirDialog(body: String) {
        composeRule.onNodeWithText(body, substring = true).assert(hasAnyAncestor(hasScrollAction()))
        composeRule.runOnIdle {
            assertEquals(0.28f, ShadowDialog.getLatestDialog().window!!.attributes.dimAmount, 0.001f)
        }
    }

    private fun layoutOf(text: String): TextLayoutResult {
        val layouts = mutableListOf<TextLayoutResult>()
        composeRule.onNodeWithText(text, useUnmergedTree = true)
            .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
        return layouts.single()
    }

    private fun assertWholeWords(text: String) {
        val layout = layoutOf(text)
        (0 until layout.lineCount - 1).forEach { line ->
            val end = layout.getLineEnd(line)
            assertTrue(
                "\"$text\" breaks a word after \"${text.substring(0, end)}\"",
                text[end - 1].isWhitespace() || text[end - 1] == '-' || text[end].isWhitespace()
            )
        }
    }

    private fun repositoryWithPin(
        notificationsAllowed: Boolean = true,
        bluetoothAllowed: Boolean = true,
        exactAlarmAllowed: Boolean = true
    ): SecurityStateRepository {
        val repository = SecurityStateRepository(
            InMemorySharedPreferences(),
            JvmPrefsCrypto(),
            notificationsAllowedProvider = { notificationsAllowed },
            bluetoothConnectAllowedProvider = { bluetoothAllowed },
            exactAlarmAllowedProvider = { exactAlarmAllowed }
        )
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        return repository
    }

    private fun showSettings(
        repository: SecurityStateRepository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto()),
        fontScale: Float = 1f
    ) = show(fontScale) {
        SettingsScreen(
            repository = repository,
            onNavigateToPinManagement = {},
            onBack = {},
            useSystemColors = false,
            onUseSystemColorsChange = {}
        )
    }

    /** A card as the screen holds it: scrolling, inside the 20 dp gutter. */
    private fun showInScroll(fontScale: Float, content: @Composable () -> Unit) = show(fontScale) {
        Column(Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 20.dp)) { content() }
    }

    private fun show(fontScale: Float = 1f, content: @Composable () -> Unit) {
        composeRule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale)) {
                AirgateTheme { Surface(color = MaterialTheme.colorScheme.background, content = content) }
            }
        }
    }
}
