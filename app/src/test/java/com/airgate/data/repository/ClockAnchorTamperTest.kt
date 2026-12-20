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
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The persisted clock anchor carries a keyed MAC: an edited or deleted anchor
 * latches the tamper flag, the timeline never restarts at boot because of it,
 * and a keystore failure never latches tamper.
 */
class ClockAnchorTamperTest {

    /** JVM crypto whose MAC can be made to fail, like a keystore outage. */
    private class FlakyCrypto(private val delegate: JvmPrefsCrypto = JvmPrefsCrypto()) : PrefsCrypto by delegate {
        var failing = false
        override fun hmac(data: ByteArray): ByteArray {
            if (failing) throw IllegalStateException("keystore unavailable")
            return delegate.hmac(data)
        }
    }

    private val prefs = InMemorySharedPreferences()
    private val crypto = FlakyCrypto()
    private var elapsed = 1_000L

    private fun repository() = SecurityStateRepository(prefs, crypto) { elapsed }

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `moving the stored anchor forward latches tamper`() {
        val repository = repository()
        repository.setPinLockoutUntil(repository.getMonotonicNow() + 60_000L)
        repository.checkpointClock()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        prefs.edit().putLong("monotonic_clock_anchor", prefs.getLong("monotonic_clock_anchor", 0L) + ONE_DAY_MS).commit()

        repository().getMonotonicNow()
        assertTrue("the edit must latch tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `deleting the MAC latches tamper`() {
        repository().checkpointClock()
        assertTrue(prefs.contains("monotonic_clock_anchor_mac"))
        ProtectedPrefsStore.consumeProcessTamperFlag()

        prefs.edit().remove("monotonic_clock_anchor_mac").commit()

        repository().getMonotonicNow()
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a damaged anchor never restarts the timeline at boot`() {
        prefs.edit().putLong("monotonic_clock_anchor", 500_000L).putLong("monotonic_clock_anchor_elapsed", 0L).commit()
        repository().checkpointClock()
        prefs.edit().putString("monotonic_clock_anchor_mac", "AAAA").commit()

        assertTrue(repository().getMonotonicNow() >= 500_000L)
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a keystore failure never latches tamper`() {
        repository().checkpointClock()
        // The MAC marker is stored on the write thread; it lands before the outage.
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        val anchorBefore = prefs.getLong("monotonic_clock_anchor", -1L)

        // The clock alone: other protected reads latch on a keystore failure by design.
        val clock = MonotonicClock(prefs, store = ProtectedPrefsStore(prefs, crypto)) { elapsed }
        crypto.failing = true
        elapsed = 100_000L
        clock.persistNow()
        clock.now()

        assertEquals("a write without a MAC is skipped", anchorBefore, prefs.getLong("monotonic_clock_anchor", -1L))
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
        crypto.failing = false
        repository().getMonotonicNow()
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a plain anchor from an earlier version is adopted and gains a MAC`() {
        prefs.edit()
            .putLong("monotonic_clock_anchor", 500_000L)
            .putLong("monotonic_clock_anchor_elapsed", 0L)
            .putInt("monotonic_clock_anchor_boot", -1)
            .commit()

        val repository = repository()
        assertEquals(501_000L, repository.getMonotonicNow())
        repository.checkpointClock()

        assertTrue(prefs.contains("monotonic_clock_anchor_mac"))
        elapsed = 2_000L
        assertEquals(502_000L, repository().getMonotonicNow())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    private companion object {
        const val ONE_DAY_MS = 24 * 60 * 60 * 1000L
    }
}
