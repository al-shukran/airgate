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

package com.airgate.data.repository

import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The PIN lockout counter and deadline are protected state: a file edit cannot
 * zero them, delete them, or overflow the counter into "no lockout".
 */
class PinLockoutIntegrityTest {

    private val prefs = InMemorySharedPreferences()
    private var elapsed = 1_000L
    private val store = ProtectedPrefsStore(prefs, JvmPrefsCrypto())
    private val pinStore = PinStore(prefs, store, MonotonicClock(prefs) { elapsed })

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `counter and deadline are not stored in the clear`() {
        pinStore.incrementPinFailedAttempts()
        pinStore.setPinLockoutUntil(60_000L)

        val plain = prefs.all.filter { (key, value) -> key.startsWith("pin_") && (value is Int || value is Long) }
        assertTrue("no plain lockout values: $plain", plain.isEmpty())
    }

    @Test
    fun `a plain zero written over the counter does not reset it`() {
        repeat(4) { pinStore.incrementPinFailedAttempts() }
        val counterKey = prefs.all.keys.single { it.startsWith("pin_failed_attempts") }
        prefs.edit().putString(counterKey, "0").apply()

        assertTrue(pinStore.getPinFailedAttempts() >= PinLockoutPolicy.MAX_ATTEMPTS)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `deleting the counter and deadline keeps the lockout`() {
        repeat(PinLockoutPolicy.MAX_ATTEMPTS) { pinStore.incrementPinFailedAttempts() }
        pinStore.setPinLockoutUntil(elapsed + 30_000L)
        prefs.all.keys.filter { it.startsWith("pin_failed_attempts") || it.startsWith("pin_lockout_until") }
            .forEach { prefs.edit().remove(it).apply() }

        assertTrue("a deleted deadline must not unlock", pinStore.getPinLockoutRemainingMs() > 0L)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `the counter saturates instead of overflowing`() {
        store.protectedPutString("pin_failed_attempts_protected", Int.MAX_VALUE.toString())

        val next = requireNotNull(pinStore.incrementPinFailedAttempts())

        assertEquals(Int.MAX_VALUE, next)
        assertTrue(PinLockoutPolicy.lockoutMs(next) > 0L)
        assertEquals(Int.MAX_VALUE, pinStore.getPinFailedAttempts())
    }

    @Test
    fun `a reset keeps working and raises no tamper`() {
        repeat(3) { pinStore.incrementPinFailedAttempts() }
        pinStore.resetPinFailedAttempts()
        pinStore.setPinLockoutUntil(0L)

        assertEquals(0, pinStore.getPinFailedAttempts())
        assertEquals(0L, pinStore.getPinLockoutRemainingMs())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `legacy plain values are still honoured until migrated`() {
        prefs.edit().putInt("pin_failed_attempts", 3).putLong("pin_lockout_until", 0L).apply()

        assertEquals(3, pinStore.getPinFailedAttempts())
        assertEquals(4, pinStore.incrementPinFailedAttempts())
        assertEquals(4, pinStore.getPinFailedAttempts())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }
}
