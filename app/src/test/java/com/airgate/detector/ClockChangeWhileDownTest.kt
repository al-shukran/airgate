/*
 * Copyright (C) 2026 The Airgate project contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package com.airgate.detector

import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.telephony.TelephonyManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.JvmPrefsCrypto
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.BreachEvent
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.InMemorySharedPreferences
import com.airgate.testutil.drainProtectedWrites
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf

/**
 * A clock change made while the watchdog process is down sends no broadcast to
 * it (the receiver is registered at runtime), so the restarted detector must
 * judge the stored baseline itself.
 */
@RunWith(AndroidJUnit4::class)
class ClockChangeWhileDownTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val listener = RecordingListener()
    private val repository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto(), bootCountProvider = { 7 })
    private var clockOffsetMs = 1_000_000L

    private fun detector(): SystemSettingsDetector {
        drainProtectedWrites()
        return SystemSettingsDetector(context, listener, repository) { clockOffsetMs }
    }

    @Before
    fun setUp() {
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true, clockSkewToleranceMinutes = 5), armedPinVerified = true)
        val telephony = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        shadowOf(telephony).setSimState(0, TelephonyManager.SIM_STATE_ABSENT)
    }

    private fun types() = listener.events.map { it.violationType }

    private fun restartAndPoll(shiftMs: Long): SystemSettingsDetector {
        detector() // running, baseline stored
        clockOffsetMs += shiftMs // the process is down
        return detector().also { restarted -> repeat(3) { restarted.checkSettingsState() } }
    }

    @Test
    fun `a clock moved back while the process was down is reported after the restart`() {
        restartAndPoll(-3_600_000L)

        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), types())
    }

    @Test
    fun `a clock moved forward while the process was down is reported after the restart`() {
        restartAndPoll(3_600_000L)

        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), types())
    }

    @Test
    fun `putting the clock back after the restart does not hide the change`() {
        val restarted = restartAndPoll(-3_600_000L)
        clockOffsetMs += 3_600_000L
        restarted.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))

        assertEquals(ViolationType.SYSTEM_CLOCK_CHANGED, types().firstOrNull())
    }

    @Test
    fun `control - a restart with the clock unchanged reports nothing`() {
        restartAndPoll(0L)

        assertTrue(listener.events.isEmpty())
    }

    private class RecordingListener : SignalListener {
        val events = mutableListOf<BreachEvent>()

        override fun onBreachDetected(event: BreachEvent) {
            events += event
        }
    }
}
