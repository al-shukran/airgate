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
import android.text.InputType
import android.view.View
import android.view.inputmethod.EditorInfo
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTouchHeightIsEqualTo
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.unit.dp
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog
import kotlin.math.abs

/** The PIN field and the dialog shell of the Clear Air design. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ClearAirDialogTest {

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
    fun theFieldKeepsItsLabelAndMasksDigitsOnANumberKeyboard() {
        showPinDialog(repositoryWithPin())

        val field = composeRule.onNode(hasSetTextAction())
        field.assert(hasText("Armed PIN"))
        field.assert(SemanticsMatcher.keyIsDefined(SemanticsProperties.Password))
        field.performTextInput("12a-34")

        val masked = 0x2022.toChar().toString().repeat(4)
        field.assert(SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(masked)))
        composeRule.runOnIdle {
            val info = EditorInfo()
            ShadowDialog.getLatestDialog().window!!.decorView.findFocus().onCreateInputConnection(info)
            assertEquals(InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD, info.inputType)
        }
    }

    @Test
    fun lockoutReplacesTheFieldWithItsLineAndDisablesConfirm() {
        val repository = repositoryWithPin()
        repository.setPinLockoutUntil(repository.getMonotonicNow() + 60_000L)
        composeRule.mainClock.autoAdvance = false

        showPinDialog(repository)

        composeRule.onNodeWithText("Too many failed attempts", substring = true).assertIsDisplayed()
        composeRule.onAllNodes(hasSetTextAction()).assertCountEquals(0)
        composeRule.onNodeWithText("Verify").assertIsNotEnabled()
    }

    @Test
    fun theDialogButtonsKeep48DpTouchTargets() {
        showPinDialog(repositoryWithPin())

        composeRule.onNodeWithText("Verify").assertTouchHeightIsEqualTo(48.dp)
        composeRule.onNodeWithText("Cancel").assertTouchHeightIsEqualTo(48.dp)
    }

    @Test
    fun theWindowBehindIsDimmedByTheDayAmount() {
        showPinDialog(repositoryWithPin())

        assertDim(0.28f)
    }

    @Test
    @Config(qualifiers = "+night")
    fun theWindowBehindIsDimmedByTheNightAmount() {
        showPinDialog(repositoryWithPin())

        assertDim(0.45f)
    }

    /** The keyboard's insets, sent to the window as the system sends them, move both actions clear of it. */
    @Test
    @Config(qualifiers = "w320dp-h640dp-xhdpi")
    fun theDialogKeepsItsActionsAboveTheKeyboard() {
        showPinDialog(repositoryWithPin())
        composeRule.waitForIdle()
        val keyboard = 400
        composeRule.runOnIdle {
            ViewCompat.dispatchApplyWindowInsets(
                dialogDecor(),
                WindowInsetsCompat.Builder()
                    .setInsets(WindowInsetsCompat.Type.ime(), Insets.of(0, 0, 0, keyboard))
                    .setVisible(WindowInsetsCompat.Type.ime(), true)
                    .build()
            )
        }
        composeRule.waitForIdle()

        val top = composeRule.runOnIdle { dialogDecor().height - keyboard }
        listOf("Cancel", "Verify").forEach { action ->
            val bottom = composeRule.onNodeWithText(action).fetchSemanticsNode().boundsInWindow.bottom
            assertTrue("$action ends at $bottom, under the keyboard at $top", bottom <= top)
        }
    }

    private fun dialogDecor(): View = ShadowDialog.getLatestDialog().window!!.decorView

    @Test
    fun theFadeRuleCoversCutBodyTextAndNothingElse() {
        assertFalse("fits", dialogFadeShown(scrollOffset = 0, viewportHeight = 500, bodyHeight = 400))
        assertTrue("body cut", dialogFadeShown(scrollOffset = 0, viewportHeight = 300, bodyHeight = 400))
        assertFalse("body just ended", dialogFadeShown(scrollOffset = 100, viewportHeight = 300, bodyHeight = 400))
        assertFalse("what follows is cut", dialogFadeShown(scrollOffset = 150, viewportHeight = 300, bodyHeight = 400))
    }

    @Test
    @Config(qualifiers = "w360dp-h560dp-xhdpi")
    fun theDryRunBodyFadesWhileCutAt200PercentAndNotAtTheEnd() {
        RuntimeEnvironment.setFontScale(2f)
        show {
            ClearAirDialog(
                title = "Turn OFF Dry-Run Mode?",
                body = DRY_RUN_BODY,
                confirmLabel = "Yes, Go Live",
                onConfirm = {},
                onDismiss = {},
                danger = true
            )
        }
        val region = composeRule.onNode(hasScrollAction())
        val body = layoutOf(DRY_RUN_BODY)
        val viewport = region.fetchSemanticsNode().size.height
        assertTrue("the body must be cut for this test", body.size.height > viewport)

        // Put the bottom edge through the glyphs of a line, where an unfaded edge shows ink.
        val line = (0 until body.lineCount).first { body.getLineBaseline(it) - 6 > viewport }
        scrollBy(body.getLineBaseline(line) - 6 - viewport)
        assertTrue("cut body text must fade out", ink(region.captureToImage(), viewport - 4, viewport) < 0.15f)

        scrollBy(10_000f)
        val end = region.fetchSemanticsNode().size.height
        val lastBaseline = (body.getLineBaseline(body.lineCount - 1) - (body.size.height - end)).toInt()
        assertTrue(
            "no fade at the end of the scroll",
            ink(region.captureToImage(), lastBaseline - 8, lastBaseline) > 0.45f
        )
    }

    @Test
    @Config(qualifiers = "w360dp-h740dp-xhdpi")
    fun theFadeIsNotDrawnOverWhatFollowsTheBody() {
        show {
            ClearAirDialog(title = "Title", body = "Short body.", confirmLabel = "OK", onConfirm = {}, onDismiss = {}) {
                Box(Modifier.fillMaxWidth().height(900.dp).background(Color.Black))
            }
        }
        val region = composeRule.onNode(hasScrollAction())
        val viewport = region.fetchSemanticsNode().size.height

        assertTrue(ink(region.captureToImage(), viewport - 4, viewport) > 0.9f)
    }

    /** Every dialog title of the app, on the narrowest screen at the largest font. */
    @Test
    @Config(qualifiers = "w320dp-h640dp-xhdpi")
    fun noDialogTitleEndsALineInsideAWordAt200Percent() {
        RuntimeEnvironment.setFontScale(2f)

        val cut = titleLayouts().mapNotNull { (title, layout) ->
            (0 until layout.lineCount - 1)
                .map { layout.getLineEnd(it) }
                .firstOrNull { !title[it - 1].isWhitespace() && title[it - 1] != '-' && !title[it].isWhitespace() }
                ?.let { title.substring(0, it) + "|" + title.substring(it) }
        }

        assertEquals(emptyList<String>(), cut)
    }

    @Test
    @Config(qualifiers = "w320dp-h640dp-xhdpi")
    fun everyDialogTitleKeepsItsSizeAtTheDefaultFont() {
        titleLayouts().forEach { (title, layout) ->
            // The layout names the style the title was given, not the size it chose, so the
            // lines are compared with the same title measured in that style.
            val input = layout.layoutInput
            val unshrunk = TextMeasurer(input.fontFamilyResolver, input.density, input.layoutDirection)
                .measure(input.text, input.style, constraints = input.constraints)
            assertEquals(title, unshrunk.lineWidths(), layout.lineWidths())
        }
    }

    private fun TextLayoutResult.lineWidths() = (0 until lineCount).map { getLineRight(it) - getLineLeft(it) }

    private fun titleLayouts(): List<Pair<String, TextLayoutResult>> {
        var title by mutableStateOf(DIALOG_TITLES.first())
        show { ClearAirDialog(title = title, body = "Body.", confirmLabel = "OK", onConfirm = {}, onDismiss = {}) }
        return DIALOG_TITLES.map { next ->
            composeRule.runOnIdle { title = next }
            composeRule.waitForIdle()
            next to layoutOf(next)
        }
    }

    @Test
    fun theDangerDialogHasARoseCapsule() {
        show {
            ClearAirDialog(title = "T", body = "B", confirmLabel = "Reset Defaults", onConfirm = {}, onDismiss = {}, danger = true)
        }

        val image = composeRule.onNodeWithText("Reset Defaults").captureToImage()
        assertEquals(Color(0xFFB3261E), image.toPixelMap()[image.width / 8, image.height / 2])
    }

    // The height the keyboard leaves of a 360 x 740 screen. The width is 320 dp, the platform's dialog
    // width: on a wider screen Robolectric's window never settles around a text field.
    @Test
    @Config(qualifiers = "w320dp-h400dp-xhdpi")
    fun aSmallScreenAt200PercentShowsAWrongPinAndTheLockoutByItself() {
        RuntimeEnvironment.setFontScale(2f)
        val repository = repositoryWithPin()
        repeat(3) { repository.incrementPinFailedAttempts() }
        showPinDialog(repository)

        composeRule.onNode(hasSetTextAction()).performScrollTo().assertIsDisplayed()
        enterAndVerify("000000")
        waitFor("Incorrect PIN")
        assertWholeLineShown("Incorrect PIN")
        composeRule.onNodeWithText("Cancel").assertIsDisplayed()
        composeRule.onNodeWithText("Verify").assertIsDisplayed()

        enterAndVerify("000000")
        waitFor("Too many failed attempts")
        assertWholeLineShown("Too many failed attempts")
        composeRule.onNodeWithText("Cancel").assertIsDisplayed()
        composeRule.onNodeWithText("Verify").assertIsDisplayed()
    }

    /** Displayed is not enough here: a line cut by the scroll region counts as displayed. */
    private fun assertWholeLineShown(text: String) {
        val node = composeRule.onNodeWithText(text, substring = true, useUnmergedTree = true).fetchSemanticsNode()
        assertEquals("$text is cut", node.size.height.toFloat(), node.boundsInRoot.height, 1f)
    }

    private fun enterAndVerify(pin: String) {
        composeRule.onNode(hasSetTextAction()).performTextInput(pin)
        composeRule.onNodeWithText("Verify").performClick()
    }

    private fun waitFor(text: String) {
        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.waitForIdle()
    }

    private fun assertDim(amount: Float) {
        composeRule.runOnIdle {
            assertEquals(amount, ShadowDialog.getLatestDialog().window!!.attributes.dimAmount, 0.001f)
        }
    }

    private fun layoutOf(text: String): TextLayoutResult {
        val layouts = mutableListOf<TextLayoutResult>()
        composeRule.onNodeWithText(text).fetchSemanticsNode()
            .config[SemanticsActions.GetTextLayoutResult].action!!.invoke(layouts)
        return layouts.single()
    }

    private fun scrollBy(pixels: Float) {
        composeRule.onNode(hasScrollAction()).performSemanticsAction(SemanticsActions.ScrollBy) { it(0f, pixels) }
        composeRule.waitForIdle()
    }

    /** The strongest contrast to the dialog's fill among the pixel rows [from] until [to]. */
    private fun ink(image: ImageBitmap, from: Int, to: Int): Float {
        val pixels = image.toPixelMap()
        val fill = Color(0xFFFFFDF8)
        return (from until to).maxOf { y ->
            (0 until image.width).maxOf { x ->
                val pixel = pixels[x, y]
                maxOf(abs(pixel.red - fill.red), abs(pixel.green - fill.green), abs(pixel.blue - fill.blue))
            }
        }
    }

    private fun showPinDialog(repository: SecurityStateRepository) {
        show {
            PinVerifyDialog(
                repository = repository,
                title = "Confirm Action",
                description = "Enter your Armed PIN.",
                onDismiss = {},
                onVerified = {}
            )
        }
    }

    private fun show(content: @Composable () -> Unit) {
        val launched = ActivityScenario.launch(ComponentActivity::class.java)
        scenario = launched
        launched.onActivity { activity -> activity.setContent { AirgateTheme { content() } } }
    }

    private fun repositoryWithPin(): SecurityStateRepository {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefs = context.getSharedPreferences("clear_air_dialog_test", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        val repository = SecurityStateRepository(prefs)
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        return repository
    }

    private companion object {
        val DIALOG_TITLES = listOf(
            "Acknowledge Security Alarm",
            "Allow Debugging",
            "Armed PIN Required",
            "Bluetooth Detection Required",
            "Cancel Pending Wipe",
            "Clear Threat Streak",
            "Current PIN",
            "Disarm & Dismiss Alarm",
            "Exact Alarms Required",
            "Notifications Required",
            "Pause Protection",
            "Reset Threat Score",
            "Reset to Default Settings?",
            "Turn OFF Dry-Run Mode?",
            "Weaken Protection"
        )
        const val DRY_RUN_BODY = "With dry-run OFF, the app will perform a REAL factory reset (or user removal) " +
            "the moment the threat threshold is reached. A wipe is unrecoverable — there is no undo. " +
            "Are you sure you want to go live?"
    }
}
