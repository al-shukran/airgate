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
import java.util.concurrent.TimeUnit
import java.util.concurrent.CountDownLatch

@RunWith(AndroidJUnit4::class)
class SystemSettingsDetectorTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val listener = RecordingListener()
    private val repository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto())
    private var clockOffsetMs = 0L

    // A detector stores its clock baseline on the write thread; a new one (a
    // restart) reads it only after the earlier writes landed.
    private fun detector(): SystemSettingsDetector {
        drainProtectedWrites()
        return SystemSettingsDetector(context, listener, repository) { clockOffsetMs }
    }

    private fun arm(armed: Boolean = true) {
        repository.saveConfig(AppConfig(isEnabled = armed, dryRunMode = true, clockSkewToleranceMinutes = 5), armedPinVerified = true)
    }

    @Before
    fun setUp() {
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        arm()
        val telephony = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        shadowOf(telephony).setSimState(0, TelephonyManager.SIM_STATE_ABSENT)
    }

    private fun types() = listener.events.map { it.violationType }

    @Test
    fun `a clean device raises nothing`() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0)
        Settings.Global.putInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0)

        detector().checkSettingsState()

        assertTrue(listener.events.isEmpty())
    }

    @Test
    fun `usb debugging on is reported once while it stays on`() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.ADB_ENABLED, 1)
        val detector = detector()

        detector.checkSettingsState()
        detector.checkSettingsState()

        assertEquals(listOf(ViolationType.ADB_ENABLED_FLIP), types())
    }

    @Test
    fun `developer options on is reported`() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 1)

        detector().checkSettingsState()

        assertEquals(listOf(ViolationType.DEVELOPER_OPTIONS_TOGGLE), types())
    }

    @Test
    fun `a sim card present at start is reported`() {
        val telephony = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        shadowOf(telephony).setSimState(0, TelephonyManager.SIM_STATE_READY)

        detector().checkSettingsState()

        assertEquals(listOf(ViolationType.SIM_STATE_CHANGED), types())
    }

    @Test
    fun `a state already on while paused is reported after arming`() {
        Settings.Global.putInt(context.contentResolver, Settings.Global.ADB_ENABLED, 1)
        arm(armed = false)
        val detector = detector()
        detector.checkSettingsState()
        assertTrue(listener.events.isEmpty())

        arm()
        detector.checkSettingsState()

        assertEquals(listOf(ViolationType.ADB_ENABLED_FLIP), types())
    }

    @Test
    fun `small clock changes add up to a breach`() {
        val detector = detector()

        repeat(3) {
            clockOffsetMs += 2 * 60_000L
            detector.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))
        }

        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), types())
    }

    @Test
    fun `a detector built while a baseline is still being stored starts from it`() {
        // Within one boot a restart keeps the stored baseline.
        val booted = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto(), bootCountProvider = { 7 })
        val first = SystemSettingsDetector(context, listener, booted) { clockOffsetMs }
        drainProtectedWrites()
        val release = CountDownLatch(1)
        SecurityStateRepository.writeAsync { release.await(5, TimeUnit.SECONDS) }
        try {
            clockOffsetMs = 6 * 60_000L
            first.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))
            // A restart while the new baseline is still on the write thread.
            val second = SystemSettingsDetector(context, listener, booted) { clockOffsetMs }
            clockOffsetMs = 7 * 60_000L
            second.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))
        } finally {
            release.countDown()
        }

        assertEquals("one shift past the tolerance is one breach", listOf(ViolationType.SYSTEM_CLOCK_CHANGED), types())
    }

    @Test
    fun `a shift the poll reported is not reported again by the broadcast`() {
        val detector = detector()
        clockOffsetMs = 6 * 60_000L

        detector.checkSettingsState()
        detector.checkSettingsState()
        detector.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))

        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), types())
    }

    @Test
    fun `the poll does not report a shift within tolerance`() {
        val detector = detector()
        clockOffsetMs = 4 * 60_000L

        detector.checkSettingsState()

        assertTrue(listener.events.isEmpty())
    }

    @Test
    fun `a boot count written while the process was down keeps the baseline of the same boot`() {
        var boot = 7
        val booted = SecurityStateRepository(
            InMemorySharedPreferences(), JvmPrefsCrypto(), bootCountProvider = { boot }, bootIdProvider = { "boot-a" }
        )
        booted.saveConfig(AppConfig(isEnabled = true, dryRunMode = true, clockSkewToleranceMinutes = 5), armedPinVerified = true)
        SystemSettingsDetector(context, listener, booted) { clockOffsetMs }
        drainProtectedWrites()
        clockOffsetMs -= 3_600_000L
        boot = 8 // the boot count changes; same boot id

        SystemSettingsDetector(context, listener, booted) { clockOffsetMs }.checkSettingsState()

        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), types())
    }

    @Test
    fun `a clock change within tolerance raises nothing`() {
        clockOffsetMs = 0L
        val detector = detector()
        clockOffsetMs = 4 * 60_000L
        detector.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))

        assertTrue(listener.events.isEmpty())
    }

    @Test
    fun `broadcast filter retains clock and sim monitoring`() {
        val filter = detector().getIntentFilter()

        assertTrue(filter.hasAction(Intent.ACTION_TIME_CHANGED))
        assertTrue(filter.hasAction(Intent.ACTION_TIMEZONE_CHANGED))
        assertTrue(filter.hasAction("android.intent.action.SIM_STATE_CHANGED"))
        assertEquals(3, filter.countActions())
    }

    private class RecordingListener : SignalListener {
        val events = mutableListOf<BreachEvent>()

        override fun onBreachDetected(event: BreachEvent) {
            events += event
        }
    }
}
