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

import android.os.SystemClock
import android.view.MotionEvent
import androidx.activity.ComponentActivity
import androidx.activity.ComponentDialog
import androidx.activity.compose.setContent
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertWidthIsEqualTo
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/** The Clear Air dialog shell: what may dismiss it and how wide it is. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp-xhdpi")
class ClearAirDialogShellTest {

    @get:Rule
    val composeRule = createEmptyComposeRule()

    private var scenario: ActivityScenario<ComponentActivity>? = null

    private var dismissals = 0

    @After
    fun closeActivity() {
        scenario?.close()
    }

    @Test
    fun backAndAnOutsideTapDismiss() {
        showDialog()

        tapBesideThePanel()
        assertEquals("the outside tap", 1, dismissals)
        pressBack()
        assertEquals("back", 2, dismissals)
    }

    @Test
    fun backAndAnOutsideTapDoNothingWhileDismissIsDisabled() {
        showDialog(dismissEnabled = false)

        tapBesideThePanel()
        pressBack()

        assertEquals(0, dismissals)
    }

    @Test
    fun thePanelIs24DpFromEachSideOfA360DpScreen() {
        showDialog()

        assertPanelWidth(312.dp)
    }

    @Test
    @Config(qualifiers = "w411dp-h915dp-xhdpi")
    fun thePanelIs24DpFromEachSideOfA411DpScreen() {
        showDialog()

        assertPanelWidth(363.dp)
    }

    @Test
    @Config(qualifiers = "w800dp-h1280dp-xhdpi")
    fun thePanelStopsAtThePlatformMaximumOnAWideScreen() {
        showDialog()

        assertPanelWidth(560.dp)
    }

    private fun showDialog(dismissEnabled: Boolean = true) {
        val launched = ActivityScenario.launch(ComponentActivity::class.java)
        scenario = launched
        launched.onActivity { activity ->
            activity.setContent {
                AirgateTheme {
                    ClearAirDialog(
                        title = "Title",
                        body = "Body",
                        confirmLabel = "OK",
                        onConfirm = {},
                        onDismiss = { dismissals++ },
                        dismissEnabled = dismissEnabled
                    )
                }
            }
        }
        composeRule.waitForIdle()
    }

    private fun assertPanelWidth(width: Dp) {
        composeRule.onNode(SemanticsMatcher.keyIsDefined(SemanticsProperties.PaneTitle)).assertWidthIsEqualTo(width)
    }

    /** A tap 10 dp from the left edge of the screen, half way down. */
    private fun tapBesideThePanel() {
        composeRule.runOnIdle {
            val dialog = ShadowDialog.getLatestDialog()
            val decor = dialog.window!!.decorView
            val window = IntArray(2).also(decor::getLocationOnScreen)
            val x = 10f * decor.resources.displayMetrics.density - window[0]
            val y = decor.height / 2f
            val time = SystemClock.uptimeMillis()
            listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP).forEach { action ->
                val event = MotionEvent.obtain(time, time, action, x, y, 0)
                dialog.dispatchTouchEvent(event)
                event.recycle()
            }
        }
        composeRule.waitForIdle()
    }

    private fun pressBack() {
        composeRule.runOnIdle { (ShadowDialog.getLatestDialog() as ComponentDialog).onBackPressedDispatcher.onBackPressed() }
        composeRule.waitForIdle()
    }
}
