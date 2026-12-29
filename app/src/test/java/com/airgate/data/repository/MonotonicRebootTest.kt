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
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.FailingCommits
import com.airgate.testutil.FailingReadsCrypto
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Reboot handling of the monotonic clock and wall-clock independence of the
 * scoring windows, through the checkpoint and boot-count seams.
 */
class MonotonicRebootTest {

    private val prefs = InMemorySharedPreferences()
    private var elapsed = 5_000L
    private var boot = 1
    private var bootId: String? = "boot-1"

    private fun repository() =
        SecurityStateRepository(prefs, JvmPrefsCrypto(), bootCountProvider = { boot }, bootIdProvider = { bootId }) { elapsed }

    @Test
    fun `a reboot loses only the time since the last checkpoint`() {
        var repository = repository()
        repository.setWipeDeadline(repository.getMonotonicNow() + 60_000L)
        var lastRemaining = repository.getWipeRemainingMs()
        assertEquals(60_000L, lastRemaining)

        repeat(5) {
            // 10 s of use ending in an audit-tick checkpoint, 5 s more that no
            // checkpoint records, then a power cycle; the service reconciles
            // 2 s after boot. The 5 s are lost; the 10 s and the 2 s count.
            elapsed += 10_000L
            repository.checkpointClock()
            elapsed += 5_000L
            boot += 1
            bootId = "boot-$boot"
            elapsed = 2_000L
            repository = repository()
            val remaining = repository.getWipeRemainingMs()
            assertEquals(lastRemaining - 12_000L, remaining)
            lastRemaining = remaining
            repository.checkpointClock()
        }
        assertEquals(0L, lastRemaining)
    }

    @Test
    fun `a checkpoint written by another thread while sampling does not jump the clock`() {
        val writer = MonotonicClock(prefs, { boot }) { elapsed }
        var interleave = false
        val reader = MonotonicClock(prefs, { boot }) {
            val sampled = elapsed
            if (interleave) {
                // Another instance persists between this read of the source
                // and the use of its value.
                interleave = false
                elapsed += 1
                writer.persistNow()
            }
            sampled
        }
        elapsed = 1_000_000L
        writer.persistNow()
        assertEquals(1_000_000L, reader.now())

        elapsed += 10_000L
        interleave = true
        val reading = reader.now()
        assertTrue("reading $reading must stay near 1_010_000", reading in 1_010_000L..1_010_001L)
    }

    @Test
    fun `a reboot is detected by boot id even when uptime has passed the old anchor`() {
        var repository = repository()
        repository.setWipeDeadline(repository.getMonotonicNow() + 60_000L) // anchor at elapsed 5 s

        boot += 1
        bootId = "boot-2"
        elapsed = 50_000L // the new boot has been up longer than the old anchor's elapsed
        repository = repository()

        // All 50 s of the new boot count (60 s - 50 s); without boot detection only 45 s would.
        assertEquals(10_000L, repository.getWipeRemainingMs())
    }

    @Test
    fun `a boot count written within one boot is not a reboot when the boot id is the same`() {
        var repository = repository()
        elapsed = 3 * 86_400_000L
        repository.setWipeDeadline(repository.getMonotonicNow() + 600_000L)

        elapsed += 1_000L
        boot += 1 // the boot count changes; same boot id
        repository = repository()

        assertEquals(599_000L, repository.getWipeRemainingMs())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `without a boot id a reboot not seen ends a deadline later, never earlier`() {
        bootId = null
        var repository = repository()
        repository.setWipeDeadline(repository.getMonotonicNow() + 60_000L) // anchor at elapsed 5 s

        boot += 1
        elapsed = 50_000L // up longer than the old anchor's elapsed: the reboot cannot be seen
        repository = repository()

        // The anchor's 5 s are lost: 15 s left instead of 10 s.
        assertEquals(15_000L, repository.getWipeRemainingMs())
    }

    @Test
    fun `an anchor written before the boot id is read without tamper and continues the boot`() {
        bootId = null
        elapsed = 100_000L
        repository().setWipeDeadline(repository().getMonotonicNow() + 600_000L)

        // An update adds the boot id; same boot, process restarted.
        bootId = "boot-1"
        elapsed += 1_000L
        val repository = repository()

        assertEquals(599_000L, repository.getWipeRemainingMs())
        repository.checkpointClock()
        elapsed += 1_000L
        assertEquals(598_000L, repository().getWipeRemainingMs())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    // --- An anchor the file refused ---

    private val jvmCrypto = JvmPrefsCrypto()
    private val crypto = FailingReadsCrypto(jvmCrypto)

    private fun clock(file: FailingCommits) =
        MonotonicClock(file, { boot }, ProtectedPrefsStore(file, crypto), { bootId }) { elapsed }

    /** A file whose anchor is from 5 s on the clock, and that refused the one from 105 s. */
    private fun refusedAt105Seconds(): FailingCommits {
        val file = FailingCommits()
        clock(file).persistNow()
        drainProtectedWrites()
        file.failCommits = true
        elapsed = 105_000L
        clock(file).persistNow()
        drainProtectedWrites()
        return file
    }

    private fun reboot(uptime: Long) {
        boot += 1
        bootId = bootId?.let { "boot-$boot" }
        elapsed = uptime
    }

    @Test
    fun `an anchor the file refused counts once in the same boot`() {
        val file = refusedAt105Seconds().afterRestart()
        elapsed = 106_000L
        assertEquals(106_000L, clock(file).now())
        assertEquals("another instance agrees", 106_000L, clock(file).now())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `an anchor the file refused counts after a reboot, whatever the uptime`() {
        val file = refusedAt105Seconds()
        reboot(uptime = 2_000L)
        assertEquals(107_000L, clock(file.afterRestart()).now())
        elapsed = 300_000L
        assertEquals(405_000L, clock(file.afterRestart()).now())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `without a boot id a refused anchor never moves the clock ahead`() {
        bootId = null
        val file = refusedAt105Seconds()
        reboot(uptime = 300_000L)
        assertEquals("the reboot cannot be seen", 300_000L, clock(file.afterRestart()).now())
    }

    @Test
    fun `a refused anchor that cannot be read yet is kept and counts at a later reading`() {
        val file = refusedAt105Seconds().afterRestart()
        reboot(uptime = 2_000L)
        crypto.failMarkers = true
        val clock = clock(file)
        clock.persistNow()
        drainProtectedWrites()
        assertEquals("not replaced", 105_000L, jvmCrypto.refusedAnchor?.reading)

        crypto.failMarkers = false
        assertEquals(107_000L, clock.now())
    }

    @Test
    fun `an anchor the file accepts is not recorded outside it`() {
        val file = FailingCommits()
        clock(file).persistNow()
        drainProtectedWrites()
        assertEquals(null, jvmCrypto.refusedAnchor)
    }

    @Test
    fun `a later anchor the file accepted wins over a refused one`() {
        val freed = refusedAt105Seconds()
        freed.failCommits = false
        elapsed = 200_000L
        clock(freed).persistNow()
        drainProtectedWrites()
        assertEquals(105_000L, jvmCrypto.refusedAnchor?.reading)
        reboot(uptime = 2_000L)
        assertEquals(202_000L, clock(freed.afterRestart()).now())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `a missing boot count still counts time since boot after a backwards reset`() {
        val clock = MonotonicClock(prefs) { elapsed }
        elapsed = 600_000L
        clock.persistNow()

        elapsed = 5_000L
        assertEquals(605_000L, MonotonicClock(prefs) { elapsed }.now())
    }

    @Test
    fun `moving the wall clock neither reopens nor freezes a group point`() {
        var wall = 1_700_000_000_000L
        val clock = MonotonicClock(prefs) { elapsed }
        val tracker = ViolationTracker(prefs, ProtectedPrefsStore(prefs, JvmPrefsCrypto()), clock, { wall }) { 1 }
        val vt = ViolationType.WIFI_TRANSCEIVER_ENABLED

        assertTrue(tracker.claimScoringGroupPoint(vt))
        wall -= 2 * 86_400_000L
        elapsed += 1_000L
        assertFalse("moving the clock back must not re-open the point", tracker.claimScoringGroupPoint(vt))
        wall += 10 * 86_400_000L
        elapsed += 1_000L
        assertFalse("moving the clock forward must not re-open the point", tracker.claimScoringGroupPoint(vt))

        elapsed += 86_400_000L
        assertTrue("the point re-opens after a day of monotonic time", tracker.claimScoringGroupPoint(vt))
    }

    @Test
    fun `a claim window survives a reboot`() {
        val vt = ViolationType.WIFI_TRANSCEIVER_ENABLED
        assertTrue(repository().claimScoringGroupPoint(vt))

        boot += 1
        elapsed = 1_000L
        assertFalse(repository().claimScoringGroupPoint(vt))
    }
}
