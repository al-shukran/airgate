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
 */package com.airgate.ui.components

import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.GraphicsMode

/**
 * A PIN stored by an earlier version (plain PBKDF2, 120,000 rounds) keeps
 * working and is re-hashed with the current parameters the first time it is
 * entered correctly. A failed upgrade keeps the old record.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PinRecordUpgradeTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    @get:Rule
    val composeRule = createComposeRule()

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun legacyRepository(): SecurityStateRepository {
        val repository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto())
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin(PIN, salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        return repository
    }

    @Test
    fun enteringAnOldPin_upgradesItsRecord() {
        val repository = legacyRepository()
        var verified = false
        composeRule.setContent {
            PinVerifyDialog(repository = repository, title = "T", description = "D", onDismiss = {}, onVerified = { verified = true })
        }

        composeRule.onNode(hasSetTextAction()).performTextReplacement(PIN)
        composeRule.onNodeWithText("Verify").performClick()
        composeRule.waitUntil(30_000) { verified }

        val upgraded = repository.getPinData()!!
        assertEquals(PinManager.KEYED_ALGORITHM, upgraded.algorithm)
        assertEquals(PinManager.CURRENT_ITERATIONS, upgraded.iterations)
        val pinManager = PinManager()
        assertTrue(pinManager.verifyPin(PIN, upgraded.salt, upgraded.hash, upgraded.iterations, upgraded.algorithm))
        assertFalse(pinManager.verifyPin("135790", upgraded.salt, upgraded.hash, upgraded.iterations, upgraded.algorithm))
    }

    @Test
    fun aFailedUpgrade_keepsTheOldRecord() {
        val repository = legacyRepository()
        val before = repository.getPinData()!!
        val decision = resolvePinGate(repository) as PinGateDecision.Verify

        upgradePinRecord(repository, PinManager(keyedMac = { throw IllegalStateException("keystore unavailable") }), PIN, decision)

        assertEquals(before, repository.getPinData())
        assertTrue(PinManager().verifyPin(PIN, before.salt, before.hash, before.iterations, before.algorithm))
    }

    @Test
    fun aRecordChangedSinceTheCheck_isNotOverwritten() {
        val repository = legacyRepository()
        val decision = resolvePinGate(repository) as PinGateDecision.Verify
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(
            pinManager.hashNewPin("135790", salt) { true }, salt, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM,
            currentPinVerified = true
        )
        val replaced = repository.getPinData()

        upgradePinRecord(repository, pinManager, PIN, decision)

        assertEquals(replaced, repository.getPinData())
    }

    private companion object {
        const val PIN = "246810"
    }
}
