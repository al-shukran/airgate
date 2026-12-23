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
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * The boot count is a global setting that can change within one boot. Such a
 * change must not read
 * as a reboot: that re-based the clock anchor to elapsed 0 and added the
 * anchor's elapsed reading a second time, so PIN lockouts expired and a grace
 * countdown ended at once.
 */
class BootCountWriteTest {
    private val prefs = InMemorySharedPreferences()
    private var elapsed = 3 * 86_400_000L // 3 days of uptime
    private var boot = 41

    private fun repository() = SecurityStateRepository(prefs, JvmPrefsCrypto(), bootCountProvider = { boot }) { elapsed }

    @After
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `a boot count written within one boot does not expire a PIN lockout`() {
        val repository = repository()
        repository.setPinLockoutUntil(repository.getMonotonicNow() + 86_400_000L)
        elapsed += 1_000L
        boot += 1

        assertEquals(86_399_000L, repository().getPinLockoutRemainingMs())
    }

    @Test
    fun `a boot count written within one boot does not end a grace countdown early`() {
        val repository = repository()
        repository.setWipeDeadline(repository.getMonotonicNow() + 600_000L)
        elapsed += 1_000L
        boot += 1

        assertEquals(599_000L, repository().getWipeRemainingMs())
    }

    @Test
    fun `a boot count written within one boot does not move the clock`() {
        val before = repository().getMonotonicNow()
        repository().checkpointClock()
        elapsed += 1_000L
        boot += 1
        assertEquals(before + 1_000L, repository().getMonotonicNow())
        elapsed += 60_000L
        assertEquals("the timeline is not shifted later either", before + 61_000L, repository().getMonotonicNow())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `control - a real reboot still counts all time since boot`() {
        val repository = repository()
        repository.setWipeDeadline(repository.getMonotonicNow() + 600_000L)
        boot += 1
        elapsed = 30_000L

        assertEquals(570_000L, repository().getWipeRemainingMs())
    }

    private val lockedPrefs = InMemorySharedPreferences()
    private var bootId = "boot-a"

    private fun lockedCountdown() = LockedBootCountdown(lockedPrefs, { boot }, { elapsed }) { bootId }

    @Test
    fun `a boot count written within one boot does not end the locked-boot countdown early`() {
        lockedCountdown().record(1L, 600_000L, live = true, includeFrp = false)
        elapsed += 1_000L
        boot += 1

        assertEquals(599_000L, lockedCountdown().pending()?.remainingMs)
    }

    @Test
    fun `the locked-boot countdown counts a reboot its boot id shows, though the new boot is up longer`() {
        elapsed = 10_000L
        lockedCountdown().record(1L, 600_000L, live = true, includeFrp = false)
        bootId = "boot-b"
        elapsed = 30_000L

        assertEquals(570_000L, lockedCountdown().pending()?.remainingMs)
    }
}
