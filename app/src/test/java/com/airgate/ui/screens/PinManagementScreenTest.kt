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

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.ui.components.PIN_NOT_COUNTED_MESSAGE
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/**
 * Rendered-behavior tests for [PinManagementScreen]. A PIN change is persisted
 * only when the new credential verifies AND the atomic save reports success; a
 * refused save surfaces an error and leaves the old PIN fully usable.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PinManagementScreenTest {

    // A new PIN is keyed by the keystore PIN key.
    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun changePin_success_persistsNewCredentialAndShowsSuccess() {
        val repository = freshRepository()
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(
            pinManager.hashPin(OLD_PIN, salt),
            salt,
            PinManager.DEFAULT_ITERATIONS,
            PinManager.DEFAULT_ALGORITHM
        )
        assertTrue(repository.isPinUsable())
        repository.consumeStateTamperFlag()

        composeRule.setContent { PinManagementScreen(repository = repository, onBack = {}) }

        composeRule.onNode(hasText("New PIN (6+ digits)")).performTextReplacement(NEW_PIN)
        composeRule.onNode(hasText("Confirm New PIN")).performTextReplacement(NEW_PIN)
        composeRule.onNodeWithText("Update PIN").performScrollTo().performClick()
        verifyCurrentPin()

        composeRule.waitUntil(timeoutMillis = PIN_CHANGE_WAIT_MS) {
            composeRule.onAllNodesWithText("PIN updated successfully", substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }

        val pinData = repository.getPinData()
        assertTrue(pinData != null)
        assertTrue(
            "the new PIN must verify against the stored credential",
            pinManager.verifyPin(NEW_PIN, pinData!!.salt, pinData.hash, pinData.iterations, pinData.algorithm)
        )
        assertFalse(
            "the old PIN must stop working after the change",
            pinManager.verifyPin(OLD_PIN, pinData.salt, pinData.hash, pinData.iterations, pinData.algorithm)
        )
        assertFalse("a change made with the old PIN is no tamper", repository.consumeStateTamperFlag())
    }

    @Test
    fun changePin_damagedPinKeyTheOldPinDoesNotUse_isReplaced() {
        val repository = freshRepository()
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(
            pinManager.hashPin(OLD_PIN, salt),
            salt,
            PinManager.DEFAULT_ITERATIONS,
            PinManager.DEFAULT_ALGORITHM
        )
        PinManager.ensurePinKey { true }
        FakeAndroidKeyStore.damage("AirgatePinKey")
        composeRule.setContent { PinManagementScreen(repository = repository, onBack = {}) }

        composeRule.onNode(hasText("New PIN (6+ digits)")).performTextReplacement(NEW_PIN)
        composeRule.onNode(hasText("Confirm New PIN")).performTextReplacement(NEW_PIN)
        composeRule.onNodeWithText("Update PIN").performScrollTo().performClick()
        verifyCurrentPin()

        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithText("PIN updated successfully", substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
        assertTrue(repository.isPinUsable())
    }

    @Test
    fun changePin_saveFailure_showsErrorAndKeepsOldPinUsable() {
        val prefs = prefsForTest()
        val healthy = SecurityStateRepository(prefs, JvmPrefsCrypto())
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        healthy.savePin(
            pinManager.hashPin(OLD_PIN, salt),
            salt,
            PinManager.DEFAULT_ITERATIONS,
            PinManager.DEFAULT_ALGORITHM
        )
        val oldPinData = healthy.getPinData()

        // A repository over the same prefs that cannot write the PIN: the change
        // must be refused, and the persisted credential must stay the old one.
        val failingRepository = SecurityStateRepository(prefs, FailingReadsCrypto().apply { failEncryptFor += "pin_record" })
        composeRule.setContent { PinManagementScreen(repository = failingRepository, onBack = {}) }

        composeRule.onNode(hasText("New PIN (6+ digits)")).performTextReplacement(NEW_PIN)
        composeRule.onNode(hasText("Confirm New PIN")).performTextReplacement(NEW_PIN)
        composeRule.onNodeWithText("Update PIN").performScrollTo().performClick()
        verifyCurrentPin()

        composeRule.waitUntil(timeoutMillis = PIN_CHANGE_WAIT_MS) {
            composeRule.onAllNodesWithText("Could not save PIN", substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }

        val reloaded = SecurityStateRepository(prefs, JvmPrefsCrypto())
        val pinData = reloaded.getPinData()
        assertTrue(pinData != null)
        assertTrue("the old credential must survive the refused save", pinData!!.hash.contentEquals(oldPinData!!.hash))
        assertTrue(
            "the old PIN must still verify after a refused change",
            pinManager.verifyPin(OLD_PIN, pinData.salt, pinData.hash, pinData.iterations, pinData.algorithm)
        )
    }

    @Test
    fun changePin_wrongPinsThatCannotBeCounted_keepTheOldPin() {
        val crypto = FailingReadsCrypto()
        val repository = SecurityStateRepository(prefsForTest(), crypto)
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(OLD_PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        val oldHash = repository.getPinData()!!.hash
        crypto.failEncryptFor += "pin_failed_attempts_protected"
        composeRule.setContent { PinManagementScreen(repository = repository, onBack = {}) }

        composeRule.onNode(hasText("New PIN (6+ digits)")).performTextReplacement(NEW_PIN)
        composeRule.onNode(hasText("Confirm New PIN")).performTextReplacement(NEW_PIN)
        composeRule.onNodeWithText("Update PIN").performScrollTo().performClick()
        verifyCurrentPin()

        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithText(PIN_NOT_COUNTED_MESSAGE).fetchSemanticsNodes().isNotEmpty()
        }
        assertTrue(repository.getPinData()!!.hash.contentEquals(oldHash))
    }

    @Test
    fun changePin_shortPin_showsError() {
        val repository = freshRepository()
        composeRule.setContent { PinManagementScreen(repository = repository, onBack = {}) }

        composeRule.onNode(hasText("New PIN (6+ digits)")).performTextReplacement("12345")
        composeRule.onNode(hasText("Confirm New PIN")).performTextReplacement("12345")
        composeRule.onNodeWithText("Update PIN").performScrollTo().performClick()

        composeRule.onNodeWithText("PIN must be at least 6 digits", substring = true)
            .performScrollTo().assertIsDisplayed()
    }

    @Test
    fun changePin_asksForTheCurrentPinBeforeReplacingIt() {
        val repository = freshRepository()
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(
            pinManager.hashPin(OLD_PIN, salt),
            salt,
            PinManager.DEFAULT_ITERATIONS,
            PinManager.DEFAULT_ALGORITHM
        )
        val oldHash = repository.getPinData()!!.hash
        composeRule.setContent { PinManagementScreen(repository = repository, onBack = {}) }

        composeRule.onNode(hasText("New PIN (6+ digits)")).performTextReplacement(NEW_PIN)
        composeRule.onNode(hasText("Confirm New PIN")).performTextReplacement(NEW_PIN)
        composeRule.onNodeWithText("Update PIN").performScrollTo().performClick()
        composeRule.waitForIdle()

        composeRule.onNode(hasText("Armed PIN")).performTextReplacement("000000")
        composeRule.onNodeWithText("Replace").performClick()
        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithText("Incorrect PIN", substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Cancel").performClick()
        composeRule.waitForIdle()

        assertTrue(
            "the credential must survive without the current PIN",
            repository.getPinData()!!.hash.contentEquals(oldHash)
        )
    }

    private fun verifyCurrentPin() {
        composeRule.onNode(hasText("Armed PIN")).performTextReplacement(OLD_PIN)
        composeRule.onNodeWithText("Replace").performClick()
    }

    private fun prefsForTest(): SharedPreferences {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefs = context.getSharedPreferences(
            "pin_management_screen_${System.currentTimeMillis()}",
            Context.MODE_PRIVATE
        )
        prefs.edit().clear().commit()
        return prefs
    }

    private fun freshRepository(): SecurityStateRepository =
        SecurityStateRepository(prefsForTest(), JvmPrefsCrypto())

    private companion object {
        const val OLD_PIN = "246810"
        const val NEW_PIN = "135790"

        /** A change from an old record runs four 600k-round derivations, several seconds each on a loaded machine. */
        const val PIN_CHANGE_WAIT_MS = 60_000L
    }
}
