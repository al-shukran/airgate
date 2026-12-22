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

package com.airgate.detector

import android.content.Context
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ViolationType
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** An airplane-mode-off episode is forgotten while paused, so arming reports an airplane mode that is still off. */
@RunWith(AndroidJUnit4::class)
class RadioLatchPauseTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val events = mutableListOf<BreachEvent>()
    private val listener = object : SignalListener {
        override fun onBreachDetected(event: BreachEvent) { events += event }
    }
    private var armed = true

    @Test
    fun airplaneModeOffIsReportedAgainAfterPauseAndRearm() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0)
        val detector = RadioStateDetector(context, listener) { armed }

        detector.checkRadioState()
        armed = false
        detector.checkRadioState()
        armed = true
        detector.checkRadioState()

        assertEquals(
            listOf(ViolationType.AIRPLANE_MODE_OFF, ViolationType.AIRPLANE_MODE_OFF),
            events.map { it.violationType }.filter { it == ViolationType.AIRPLANE_MODE_OFF }
        )
    }
}
