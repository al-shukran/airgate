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
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.data.crypto.PinManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.FreshStateAnchorRule
import com.airgate.testutil.PrivateKeystoreCrypto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

/**
 * On a real device, the settings poll can read USB debugging and the SIM
 * slots. Instrumented tests run over adb, so USB debugging is on and must be
 * reported.
 */
@RunWith(AndroidJUnit4::class)
class SystemSettingsPollInstrumentedTest {

    @get:Rule
    val freshStateAnchor = FreshStateAnchorRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    @Test
    fun usbDebuggingOn_isReadAndReported() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        val prefs = context.getSharedPreferences("settings_poll_test_" + UUID.randomUUID(), Context.MODE_PRIVATE)
        val repository = SecurityStateRepository(prefs, PrivateKeystoreCrypto())
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true))
        val events = mutableListOf<BreachEvent>()
        val detector = SystemSettingsDetector(context, object : SignalListener {
            override fun onBreachDetected(event: BreachEvent) { events += event }
        }, repository)

        assertEquals(
            "USB debugging must be readable on this device",
            1,
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED)
        )
        detector.checkSettingsState()

        assertTrue(
            "USB debugging on must be reported, got ${events.map { it.violationType }}",
            events.any { it.violationType == ViolationType.ADB_ENABLED_FLIP }
        )
    }
}
