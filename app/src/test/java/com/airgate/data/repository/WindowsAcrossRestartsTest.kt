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
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Every window timed on the persisted clock keeps its progress across restarts:
 * each restart ends it later by at most one audit tick, and never earlier.
 */
class WindowsAcrossRestartsTest {

    private val prefs = InMemorySharedPreferences()
    private val crypto = JvmPrefsCrypto()
    private var elapsed = 5_000L
    private var boot = 1
    private var repository = open()

    /** Time the phone was on since the window started. */
    private var onMs = 0L

    private val vt = ViolationType.WIFI_TRANSCEIVER_ENABLED

    private fun open() = SecurityStateRepository(
        prefs, crypto, bootCountProvider = { boot }, bootIdProvider = { "boot-$boot" }
    ) { elapsed }

    @Before
    fun clearLatch() {
        drainProtectedWrites()
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    private fun on(ms: Long) {
        elapsed += ms
        onMs += ms
    }

    private fun tick() {
        on(TICK_MS)
        repository.checkpointClock()
    }

    /** Five audit ticks, almost a sixth, then a restart; the watchdog's first tick runs 2 s after boot. */
    private fun useAndRestart() {
        repeat(5) { tick() }
        on(TICK_MS - 1L)
        boot++
        elapsed = 0L
        on(2_000L)
        repository = open()
        repository.checkpointClock()
    }

    /** [ended] reads the window, and leaves it unchanged while it runs. */
    private fun assertKeepsItsProgress(start: () -> Unit, ended: () -> Boolean) {
        repository.checkpointClock()
        start()
        onMs = 0L
        repeat(RESTARTS) { useAndRestart() }

        on(WINDOW_MS - 1L - onMs)
        assertFalse("never earlier than the window", ended())
        on(WINDOW_MS + RESTARTS * TICK_MS + 1L - onMs)
        assertTrue("at most one tick later per restart", ended())
        assertFalse(ProtectedPrefsStore.consumeProcessTamperFlag())
    }

    @Test
    fun `the PIN lockout`() = assertKeepsItsProgress(
        start = { repository.setPinLockoutUntil(repository.getMonotonicNow() + WINDOW_MS) },
        ended = { repository.getPinLockoutRemainingMs() == 0L }
    )

    @Test
    fun `the count window of a violation type`() = assertKeepsItsProgress(
        start = { repository.recordVtBreach(vt, WINDOW_MS) },
        ended = {
            repository.recordVtBreach(vt, WINDOW_MS)
            repository.getVtCount(vt) == 1
        }
    )

    @Test
    fun `the point window of a scoring group`() = assertKeepsItsProgress(
        start = { assertTrue(repository.claimScoringGroupPoint(vt, WINDOW_MS)) },
        ended = { repository.claimScoringGroupPoint(vt, WINDOW_MS) }
    )

    @Test
    fun `the alert window`() = assertKeepsItsProgress(
        start = { assertTrue(alert()) },
        ended = { alert() }
    )

    private fun alert() =
        repository.shouldTriggerAlarmAlert(vt, maxAlerts = 1, tailMinutes = (WINDOW_MS / 60_000L).toInt())

    @Test
    fun `the clock floor is still raised only every 15 minutes`() {
        val floors = mutableSetOf<Long?>()
        // 45 minutes of audit ticks.
        repeat(270) {
            tick()
            drainProtectedWrites()
            floors += crypto.recordedClockFloor
        }

        assertEquals("$floors", 3, floors.filterNotNull().size)
    }

    private companion object {
        /** One audit tick: its 10 s interval and the time the tick itself takes. */
        const val TICK_MS = 10_050L
        const val WINDOW_MS = 600_000L
        const val RESTARTS = 5
    }
}
