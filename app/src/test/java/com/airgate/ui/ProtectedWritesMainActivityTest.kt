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
import android.os.Looper
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.MainActivity
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.rules.TestRule
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/**
 * The streak reset that MainActivity starts from the wipe screen runs on the write
 * thread: the Keystore generation it raises must not happen on the main thread.
 * The app state is seeded before the activity starts, so the wipe screen is showing
 * when the test begins.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ProtectedWritesMainActivityTest {

    private val androidKeyStoreRule = AndroidKeyStoreRule()

    private val seedRule = TestRule { base, _ ->
        object : org.junit.runners.model.Statement() {
            override fun evaluate() {
                seedWipingState()
                base.evaluate()
            }
        }
    }

    private val composeRule = createAndroidComposeRule<MainActivity>()

    @get:Rule
    val rules: TestRule = RuleChain.outerRule(androidKeyStoreRule).around(seedRule).around(composeRule)

    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun streakResetFromTheWipeScreenWritesOffTheMainThread() {
        val repository = SecurityStateRepository(context)
        assertTrue(repository.getStreak() > 0)
        FakeAndroidKeyStore.clearGeneratedOn()

        composeRule.onNodeWithText("Reset Threat Score").performScrollTo().performClick()
        composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
        composeRule.onNodeWithText("Reset").performClick()
        composeRule.waitUntil(15_000) { repository.getStreak() == 0 }

        drainProtectedWrites()
        val generated = FakeAndroidKeyStore.generatedOn()
        assertTrue("no protected write ran: $generated", generated.keys.any { it.startsWith("AirgateStateGen.") })
        val onMain = generated.filterValues { it == Looper.getMainLooper().thread }.keys
        assertTrue("keys generated on the main thread: $onMain", onMain.isEmpty())
    }

    private fun seedWipingState() {
        val repository = SecurityStateRepository(context)
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        repository.setStreak(3)
        repository.setSecurityState(SecurityState.WIPING)
    }

    private companion object {
        const val PIN = "246810"
    }
}
