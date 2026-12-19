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
import com.airgate.testutil.InMemorySharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The persisted clock anchor is protected: editing it in the preferences file
 * cannot shorten a PIN lockout, and the edit latches the tamper flag.
 */
class ClockAnchorTamperTest {

    private val prefs = InMemorySharedPreferences()
    private val crypto = JvmPrefsCrypto()
    private var elapsed = 1_000L

    private fun repository() = SecurityStateRepository(prefs, crypto) { elapsed }

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `moving the stored anchor forward does not end a lockout`() {
        val repository = repository()
        repository.setPinLockoutUntil(repository.getMonotonicNow() + LOCKOUT_MS)
        ProtectedPrefsStore.consumeProcessTamperFlag()

        // Push every stored clock value a day forward, as a file edit would.
        val editor = prefs.edit()
        prefs.all.filterKeys { it.startsWith("monotonic_clock_anchor") }.forEach { (key, value) ->
            when (value) {
                is Long -> editor.putLong(key, value + ONE_DAY_MS)
                is String -> editor.putString(key, value.reversed())
            }
        }
        editor.commit()

        val reopened = repository()
        assertTrue("the lockout must still run", reopened.getPinLockoutRemainingMs() > 0L)
        assertTrue("the edit must latch tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `the anchor is kept only in the protected record`() {
        repository().checkpointClock()

        assertFalse(prefs.contains("monotonic_clock_anchor"))
        assertTrue(prefs.contains("monotonic_clock_anchor_sealed"))
    }

    @Test
    fun `a plain anchor from an earlier version is adopted, then sealed`() {
        prefs.edit()
            .putLong("monotonic_clock_anchor", 500_000L)
            .putLong("monotonic_clock_anchor_elapsed", 0L)
            .putInt("monotonic_clock_anchor_boot", -1)
            .commit()

        val repository = repository()
        assertEquals(501_000L, repository.getMonotonicNow())
        repository.checkpointClock()

        assertFalse(prefs.contains("monotonic_clock_anchor"))
        elapsed = 2_000L
        assertEquals(502_000L, repository().getMonotonicNow())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    private companion object {
        const val LOCKOUT_MS = 60_000L
        const val ONE_DAY_MS = 24 * 60 * 60 * 1000L
    }
}
