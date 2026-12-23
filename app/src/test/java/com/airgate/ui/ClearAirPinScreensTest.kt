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

package com.airgate.ui

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.Composable
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.toSize
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.MainActivity
import com.airgate.Screen
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.ui.components.QuickActionsBottomBar
import com.airgate.ui.screens.PinManagementScreen
import com.airgate.ui.theme.AirgateTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The PIN screens with the keyboard open, and the tab selected on the screens that have none of their own. */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp-xhdpi")
class ClearAirPinScreensTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createEmptyComposeRule()

    private var scenario: ActivityScenario<out ComponentActivity>? = null

    @After
    fun closeActivity() {
        scenario?.close()
    }

    @Test
    fun thePinGateSelectsHome() {
        scenario = ActivityScenario.launch(MainActivity::class.java)

        composeRule.onNodeWithTag("tabDashboard").assertIsSelected().assertIsNotEnabled()
        listOf("tabActivity", "tabSettings", "tabGuide").forEach { composeRule.onNodeWithTag(it).assertIsNotSelected() }
    }

    @Test
    fun changePinSelectsSettings() {
        show { QuickActionsBottomBar(currentScreen = Screen.PIN_MANAGEMENT, onSelect = {}) }

        composeRule.onNodeWithTag("tabSettings").assertIsSelected()
        listOf("tabDashboard", "tabActivity", "tabGuide").forEach { composeRule.onNodeWithTag(it).assertIsNotSelected() }
    }

    /** The whole app: the screen sits above the tab bar, which the keyboard covers. */
    @Test
    fun theCreatePinButtonCanBeScrolledAboveTheKeyboard() {
        scenario = ActivityScenario.launch(MainActivity::class.java)

        openKeyboard()

        assertAboveKeyboard("Set PIN & Continue")
    }

    @Test
    fun theChangePinButtonCanBeScrolledAboveTheKeyboard() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefs = context.getSharedPreferences("clear_air_pin_screens_test", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        val repository = SecurityStateRepository(prefs)
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        show { PinManagementScreen(repository = repository, onBack = {}) }

        openKeyboard()

        assertAboveKeyboard("Update PIN")
    }

    /** Edge to edge, as MainActivity is, so the keyboard's insets reach the screen. */
    private fun show(content: @Composable () -> Unit) {
        val launched = ActivityScenario.launch(ComponentActivity::class.java)
        scenario = launched
        launched.onActivity { activity ->
            activity.enableEdgeToEdge()
            activity.setContent { AirgateTheme { content() } }
        }
    }

    /** The keyboard's insets, sent to the window as the system sends them. */
    private fun openKeyboard() {
        composeRule.waitForIdle()
        scenario!!.onActivity { activity ->
            ViewCompat.dispatchApplyWindowInsets(
                activity.window.decorView,
                WindowInsetsCompat.Builder()
                    .setInsets(WindowInsetsCompat.Type.ime(), Insets.of(0, 0, 0, KEYBOARD_PX))
                    .setVisible(WindowInsetsCompat.Type.ime(), true)
                    .build()
            )
        }
        composeRule.waitForIdle()
    }

    private fun assertAboveKeyboard(button: String) {
        val node = composeRule.onNodeWithText(button).performScrollTo().fetchSemanticsNode()
        var keyboardTop = 0
        scenario!!.onActivity { keyboardTop = it.window.decorView.height - KEYBOARD_PX }
        val bounds = node.boundsInWindow
        assertTrue("$button ends at ${bounds.bottom}, under the keyboard at $keyboardTop", bounds.bottom <= keyboardTop)
        assertEquals("$button is cut", node.size.toSize(), bounds.size)
    }

    private companion object {
        /** 320 dp at xhdpi. */
        const val KEYBOARD_PX = 640
    }
}
