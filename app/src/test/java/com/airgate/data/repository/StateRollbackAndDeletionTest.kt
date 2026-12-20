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
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Stored state that a file edit can delete or roll back without breaking a MAC:
 * an older clock anchor put back with its own valid MAC, and a deleted or
 * unreadable threat score. Both latch the tamper flag and neither weakens
 * enforcement.
 */
class StateRollbackAndDeletionTest {

    private val prefs = InMemorySharedPreferences()
    private val crypto = JvmPrefsCrypto()
    private var elapsed = 1_000L

    private fun repository() = SecurityStateRepository(prefs, crypto) { elapsed }

    private val anchorKeys = listOf(
        "monotonic_clock_anchor",
        "monotonic_clock_anchor_elapsed",
        "monotonic_clock_anchor_boot",
        "monotonic_clock_anchor_mac"
    )

    @Before
    fun clearLatch() {
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `putting back an older clock anchor latches tamper and keeps the timeline`() {
        val first = repository()
        first.checkpointClock()
        val older = anchorKeys.associateWith { prefs.all[it] }

        elapsed += TWENTY_MINUTES_MS
        first.checkpointClock()
        drainProtectedWrites()
        val reached = first.getMonotonicNow()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        // The older anchor, MAC included, is put back and the phone restarts.
        val editor = prefs.edit()
        older.forEach { (key, value) ->
            when (value) {
                is Long -> editor.putLong(key, value)
                is Int -> editor.putInt(key, value)
                is String -> editor.putString(key, value)
            }
        }
        editor.commit()
        elapsed = 500L

        val now = repository().getMonotonicNow()
        assertTrue("the older anchor must latch tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
        assertTrue("the timeline must not move back: $now < $reached", now >= reached)
    }

    @Test
    fun `a restart with the current anchor does not latch tamper`() {
        val first = repository()
        first.checkpointClock()
        elapsed += TWENTY_MINUTES_MS
        first.checkpointClock()
        drainProtectedWrites()
        val reached = first.getMonotonicNow()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        elapsed = 500L
        val now = repository().getMonotonicNow()
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
        assertEquals(reached + 500L, now)
    }

    @Test
    fun `deleting the stored threat score latches tamper and never lowers it`() {
        repository().setStreak(2)
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        prefs.edit().remove("streak").commit()

        assertEquals(AppConfig.MAX_WIPE_THRESHOLD, repository().getStreak())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an unreadable threat score latches tamper and never lowers it`() {
        repository().setStreak(2)
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()

        prefs.edit().putString("streak", "enc:broken").commit()

        assertEquals(AppConfig.MAX_WIPE_THRESHOLD, repository().getStreak())
        assertTrue(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a threat score never written reads as zero without tamper`() {
        assertEquals(0, repository().getStreak())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    private companion object {
        const val TWENTY_MINUTES_MS = 20 * 60_000L
    }
}
