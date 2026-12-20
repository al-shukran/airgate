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
 * A running countdown's deadline survives edits, deletion and older copies of
 * the preferences file, which all latch the tamper flag.
 */
class WipeDeadlineTamperTest {

    private val prefs = InMemorySharedPreferences()
    private val crypto = JvmPrefsCrypto()
    private var elapsed = 1_000L

    private fun repository() = SecurityStateRepository(prefs, crypto) { elapsed }

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun startCountdown(): Long {
        val repository = repository()
        val deadline = repository.getMonotonicNow() + 60_000L
        repository.setWipeDeadline(deadline)
        ProtectedPrefsStore.consumeProcessTamperFlag()
        return deadline
    }

    private fun assertDeadlineHeld(deadline: Long) {
        assertEquals(deadline, repository().getWipeDeadline())
        assertEquals(60_000L, repository().getWipeRemainingMs())
        assertTrue("must latch tamper", ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an edited deadline still fires on time`() {
        val deadline = startCountdown()
        prefs.edit().putString("wipe_deadline_protected", "enc:broken").commit()
        assertDeadlineHeld(deadline)
    }

    @Test
    fun `a deleted deadline still fires on time`() {
        val deadline = startCountdown()
        prefs.edit().remove("wipe_deadline_protected").commit()
        assertDeadlineHeld(deadline)
    }

    @Test
    fun `an older copy without the countdown still fires on time`() {
        repository().setWipeDeadline(0L)
        val older = prefs.getString("wipe_deadline_protected", null)!!
        val deadline = startCountdown()
        prefs.edit().putString("wipe_deadline_protected", older).commit()
        assertDeadlineHeld(deadline)
    }

    @Test
    fun `a cancelled countdown stays cancelled without tamper`() {
        startCountdown()
        repository().setWipeDeadline(0L)

        assertEquals(0L, repository().getWipeDeadline())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a plain deadline from an earlier version keeps its countdown`() {
        prefs.edit().putLong("wipe_deadline", 90_000L).commit()

        assertEquals(90_000L, repository().getWipeDeadline())
        assertFalse(prefs.contains("wipe_deadline"))
        assertEquals(90_000L, repository().getWipeDeadline())
        assertEquals(90_000L, crypto.recordedWipeDeadline)
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a plain deadline added after the upgrade is ignored`() {
        val deadline = startCountdown()
        prefs.edit().putLong("wipe_deadline", deadline + 1_000_000L).commit()

        assertEquals(deadline, repository().getWipeDeadline())
    }
}
