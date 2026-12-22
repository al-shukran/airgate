package com.airgate.detector

import android.content.Context
import android.content.Intent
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
import org.junit.Test
import org.junit.runner.RunWith

/** Sub-threshold clock steps add up across a process restart and across a reboot, and are reported once they pass the tolerance. */
@RunWith(AndroidJUnit4::class)
class ClockStepsAcrossRestartTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val events = mutableListOf<BreachEvent>()
    private val listener = object : SignalListener {
        override fun onBreachDetected(event: BreachEvent) { events += event }
    }
    private var boot = 7
    private val repository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto(), bootCountProvider = { boot }).apply {
        savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        saveConfig(AppConfig(isEnabled = true, dryRunMode = true, clockSkewToleranceMinutes = 5), armedPinVerified = true)
    }
    private var offsetMs = 0L

    private fun start(): SystemSettingsDetector {
        drainProtectedWrites()
        return SystemSettingsDetector(context, listener, repository) { offsetMs }.also { drainProtectedWrites() }
    }

    private fun step(detector: SystemSettingsDetector, ms: Long) {
        offsetMs += ms
        detector.onReceive(context, Intent(Intent.ACTION_TIME_CHANGED))
        drainProtectedWrites()
    }

    @Test
    fun stepsAddUpAcrossAProcessRestart() {
        step(start(), 3 * 60_000L)
        step(start(), 3 * 60_000L)
        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), events.map { it.violationType })
    }

    @Test
    fun stepsAddUpAcrossAReboot() {
        step(start(), 3 * 60_000L)
        boot = 8
        offsetMs += 123_456_789L // a reboot resets elapsedRealtime, so the offset jumps
        step(start(), 3 * 60_000L)
        assertEquals(listOf(ViolationType.SYSTEM_CLOCK_CHANGED), events.map { it.violationType })
    }

    @Test
    fun aRebootWithAnUnchangedClockReportsNothing() {
        step(start(), 0L)
        boot = 8
        offsetMs += 123_456_789L // the reboot resets elapsedRealtime, so the offset jumps
        step(start(), 0L)

        assertEquals(emptyList<ViolationType>(), events.map { it.violationType })
    }
}
