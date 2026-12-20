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
import com.airgate.data.crypto.PrefsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The clock floor and the fail-closed threat score must not start a tamper
 * response or raise the score when nothing was tampered with: first run,
 * upgrade from a version without the floor, a lost floor, reboots, a failed
 * floor write and a transient keystore error.
 */
class FalseTamperScenariosTest {

    /** The keystore, with failures switched on and off. */
    private class FlakyCrypto(private val real: JvmPrefsCrypto) : PrefsCrypto by real {
        @Volatile var failMac = false
        @Volatile var failFloor = false

        override fun hmac(data: ByteArray): ByteArray {
            if (failMac) throw IllegalStateException("keystore unavailable")
            return real.hmac(data)
        }

        override fun recordClockFloor(floor: Long) {
            if (failFloor) throw IllegalStateException("keystore unavailable")
            real.recordClockFloor(floor)
        }
    }

    /** The released version: same keys, no clock floor. */
    private class ReleasedCrypto(real: JvmPrefsCrypto) : PrefsCrypto by real {
        override fun clockFloor(): Long? = null
        override fun recordClockFloor(floor: Long) {}
    }

    private val prefs = InMemorySharedPreferences()
    private val jvm = JvmPrefsCrypto()
    private val crypto = FlakyCrypto(jvm)
    private var elapsed = 1_000L
    private var boot = 1

    private fun repository(with: PrefsCrypto = crypto) =
        SecurityStateRepository(prefs, with, bootCountProvider = { boot }) { elapsed }

    private fun noTamper(): Boolean {
        drainProtectedWrites()
        return !ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Before
    fun clearLatch() {
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `first run reads no tamper and a zero score`() {
        val repo = repository()
        repo.getMonotonicNow()
        repo.checkpointClock()
        assertEquals(0, repo.getStreak())
        assertTrue(noTamper())
        assertTrue(noTamper().also { repository().getMonotonicNow() })
    }

    @Test
    fun `upgrade from the released version keeps the score and reads no tamper`() {
        val released = repository(ReleasedCrypto(jvm))
        released.setStreak(3)
        released.checkpointClock()
        elapsed += TWENTY_MINUTES_MS
        released.checkpointClock()
        assertTrue(noTamper())

        // Upgrade: the app restarts (no reboot) and the floor starts being kept.
        elapsed += 5_000L
        val upgraded = repository()
        upgraded.getMonotonicNow()
        assertEquals(3, upgraded.getStreak())
        assertTrue(noTamper())
        upgraded.checkpointClock()
        elapsed += TWENTY_MINUTES_MS
        upgraded.checkpointClock()
        assertTrue(noTamper())

        // Then a reboot.
        boot = 2
        elapsed = 300L
        repository().getMonotonicNow()
        assertTrue(noTamper())
    }

    @Test
    fun `reboots after deadline persists and checkpoints read no tamper`() {
        val repo = repository()
        repeat(5) {
            elapsed += 61_000L
            repo.setWipeDeadline(repo.getMonotonicNow() + 60_000L)
            elapsed += TWENTY_MINUTES_MS
            repo.checkpointClock()
        }
        assertTrue(noTamper())
        repeat(3) {
            boot += 1
            elapsed = 200L + it
            val next = repository()
            next.getMonotonicNow()
            next.checkpointClock()
            elapsed += TWENTY_MINUTES_MS
            next.checkpointClock()
            assertTrue("reboot $it", noTamper())
        }
    }

    @Test
    fun `a lost clock floor reads no tamper`() {
        val repo = repository()
        repo.checkpointClock()
        elapsed += TWENTY_MINUTES_MS
        repo.checkpointClock()
        assertTrue(noTamper())
        jvm.recordedClockFloor = null
        elapsed += 1_000L
        repository().getMonotonicNow()
        assertTrue(noTamper())
    }

    @Test
    fun `a failed floor write reads no tamper later`() {
        crypto.failFloor = true
        val repo = repository()
        repo.checkpointClock()
        elapsed += TWENTY_MINUTES_MS
        repo.checkpointClock()
        crypto.failFloor = false
        elapsed += TWENTY_MINUTES_MS
        repo.checkpointClock()
        assertTrue(noTamper())
        boot = 2
        elapsed = 100L
        repository().getMonotonicNow()
        assertTrue(noTamper())
    }

    @Test
    fun `a transient keystore error does not keep the score at the limit`() {
        repository().setStreak(2)
        assertTrue(noTamper())

        val repo = repository()
        crypto.failMac = true
        repo.getStreak()
        crypto.failMac = false
        ProtectedPrefsStore.consumeProcessTamperFlag()

        assertEquals("the readable stored score is read again", 2, repo.getStreak())
    }

    private companion object {
        const val TWENTY_MINUTES_MS = 20 * 60_000L
    }
}
