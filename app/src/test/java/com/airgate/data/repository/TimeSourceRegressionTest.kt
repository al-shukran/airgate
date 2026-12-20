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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Countdown, scoring and alert windows must not depend on the wall clock and
 * must not lose the time that passes after a reboot.
 */
class TimeSourceRegressionTest {

    private val prefs = InMemorySharedPreferences()
    private var elapsed = 600_000L
    private val repository = SecurityStateRepository(prefs, JvmPrefsCrypto()) { elapsed }

    @Before
    fun clearLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun `time since boot counts toward a countdown after a reboot`() {
        repository.setWipeDeadline(repository.getMonotonicNow() + 30_000L)

        // Reboot: the service reconciles 20 s after boot.
        elapsed = 20_000L
        val rebooted = SecurityStateRepository(prefs, JvmPrefsCrypto()) { elapsed }

        assertEquals("the 20 s since boot must count", 10_000L, rebooted.getWipeRemainingMs())
    }

    @Test
    fun `a group point claimed before the clock moved back is not frozen`() {
        val vt = ViolationType.WIFI_TRANSCEIVER_ENABLED
        // An earlier build stored a wall-clock claim time; the clock was then
        // moved back two days, so the stored time lies in the future. The
        // upgrade moves it into the protected record unchanged.
        val legacy = InMemorySharedPreferences()
        legacy.edit()
            .putLong("sg_date_${vt.scoringGroup.name}", System.currentTimeMillis() + 2 * 86_400_000L)
            .apply()
        val upgraded = SecurityStateRepository(legacy, JvmPrefsCrypto()) { elapsed }

        assertTrue("a future claim time must not block the point", upgraded.claimScoringGroupPoint(vt))
    }

    @Test
    fun `an alert cap set before the clock moved back is not frozen`() {
        val vt = ViolationType.WIFI_TRANSCEIVER_ENABLED
        val legacy = InMemorySharedPreferences()
        legacy.edit()
            .putInt("alert_count_${vt.name}", 3)
            .putLong("alert_timestamp_${vt.name}", System.currentTimeMillis() + 2 * 86_400_000L)
            .apply()
        val upgraded = SecurityStateRepository(legacy, JvmPrefsCrypto()) { elapsed }

        assertTrue(upgraded.shouldTriggerAlarmAlert(vt, 3, 60))
    }
}
