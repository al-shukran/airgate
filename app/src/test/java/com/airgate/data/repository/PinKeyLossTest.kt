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
 */package com.airgate.data.repository

import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.ui.components.PinGateDecision
import com.airgate.ui.components.resolvePinGate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A keystore-keyed PIN record whose keystore key is gone is unreadable, never a
 * wrong PIN: it cannot feed the lockout, and it routes to the unreadable-PIN
 * paths (re-provision, tamper check).
 */
class PinKeyLossTest {

    private var keyPresent = true
    private var keystoreAnswers = true

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repeat(2) { ProtectedPrefsStore.consumeOperationalFailureStreak() }
    }

    private fun repository() = SecurityStateRepository(
        InMemorySharedPreferences(),
        JvmPrefsCrypto(),
        elapsedRealtimeProvider = { 0L },
        pinKeyAvailable = {
            if (!keystoreAnswers) throw java.security.ProviderException("keystore unavailable")
            keyPresent
        }
    )

    @Test
    fun `a key that is gone latches tamper at the first read`() {
        val repository = repository()
        repository.savePin(ByteArray(32), ByteArray(16), PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())

        keyPresent = false

        // The read a screen makes (AuthPinScreen offers re-provisioning on it):
        // a PIN set again before the next audit tick cannot hide the loss.
        assertEquals(null, repository.usablePinData())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a keystore that cannot answer is no tamper`() {
        val repository = repository()
        repository.savePin(ByteArray(32), ByteArray(16), PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        keystoreAnswers = false

        assertEquals(null, repository.usablePinData())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())

        keystoreAnswers = true
        assertTrue(repository.isPinUsable())
    }

    @Test
    fun `a keyed record without its key is unreadable`() {
        val repository = repository()
        repository.savePin(ByteArray(32), ByteArray(16), PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        assertTrue(repository.isPinUsable())

        keyPresent = false

        assertFalse(repository.isPinUsable())
        assertEquals(PinGateDecision.PinUnreadable, resolvePinGate(repository))
    }

    @Test
    fun `a plain record does not depend on the key`() {
        val repository = repository()
        repository.savePin(ByteArray(32), ByteArray(16), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        keyPresent = false

        assertTrue(repository.isPinUsable())
    }

    @Test
    fun `an upgrade never overwrites a PIN changed since its check`() {
        val repository = repository()
        val old = ByteArray(32) { 1 }
        repository.savePin(old, ByteArray(16), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        val changed = ByteArray(32) { 2 }
        repository.savePin(
            changed, ByteArray(16), PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM, currentPinVerified = true
        )

        assertFalse(
            repository.replacePinIfUnchanged(old, ByteArray(32) { 3 }, ByteArray(16), PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        )
        assertTrue(repository.getPinData()!!.hash.contentEquals(changed))
    }

    @Test
    fun `setting a PIN creates the key, a check never does`() {
        var created = 0
        val manager = PinManager(keyedMac = { it }, ensureKey = { created++ })
        val salt = ByteArray(16)
        val hash = manager.hashNewPin("246810", salt) { true }
        assertEquals(1, created)

        manager.verifyPin("246810", salt, hash, PinManager.CURRENT_ITERATIONS, PinManager.KEYED_ALGORITHM)
        assertEquals(1, created)
    }
}
