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
import android.net.wifi.WifiManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ViolationType
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf

/** A Wi-Fi radio-on episode is forgotten while paused, so arming reports a radio that is still on. */
@RunWith(AndroidJUnit4::class)
class WifiRadioLatchPauseTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val events = mutableListOf<BreachEvent>()
    private val listener = object : SignalListener {
        override fun onBreachDetected(event: BreachEvent) { events += event }
    }
    private var armed = true

    @Test
    fun wifiRadioOnIsReportedAgainAfterPauseAndRearm() {
        val wifi = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        shadowOf(wifi).setWifiState(WifiManager.WIFI_STATE_ENABLED)
        val detector = NetworkDetector(context, listener, isArmed = { armed })

        detector.checkWifiRadioState()
        armed = false
        detector.checkWifiRadioState()
        armed = true
        detector.checkWifiRadioState()

        assertEquals(
            listOf(ViolationType.WIFI_TRANSCEIVER_ENABLED, ViolationType.WIFI_TRANSCEIVER_ENABLED),
            events.map { it.violationType }
        )
    }
}
