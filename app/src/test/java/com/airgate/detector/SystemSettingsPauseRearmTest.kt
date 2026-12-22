package com.airgate.detector

import android.content.Context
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
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf

/** Settings states left on across a pause are reported again after arming; a debugging block turned back on reports the setting left on. */
@RunWith(AndroidJUnit4::class)
class SystemSettingsPauseRearmTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val events = mutableListOf<BreachEvent>()
    private val listener = object : SignalListener {
        override fun onBreachDetected(event: BreachEvent) { events += event }
    }
    private val repository = SecurityStateRepository(InMemorySharedPreferences(), JvmPrefsCrypto())

    private fun config(enabled: Boolean, block: Boolean = true) {
        repository.saveConfig(AppConfig(isEnabled = enabled, dryRunMode = true, blockDebuggingFeatures = block), armedPinVerified = true)
        drainProtectedWrites()
    }

    @Before
    fun setUp() {
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        Settings.Global.putInt(context.contentResolver, Settings.Global.ADB_ENABLED, 1)
        Settings.Global.putInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0)
        val telephony = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        shadowOf(telephony).setSimState(0, TelephonyManager.SIM_STATE_READY)
    }

    @Test
    fun statesLeftOnAcrossAPauseAreReportedAgainAfterArming() {
        config(enabled = true)
        val detector = SystemSettingsDetector(context, listener, repository) { 0L }
        detector.checkSettingsState()
        config(enabled = false)
        detector.checkSettingsState()
        config(enabled = true)
        detector.checkSettingsState()

        assertEquals(
            listOf(ViolationType.ADB_ENABLED_FLIP, ViolationType.SIM_STATE_CHANGED, ViolationType.ADB_ENABLED_FLIP, ViolationType.SIM_STATE_CHANGED),
            events.map { it.violationType }
        )
    }

    @Test
    fun turningTheDebuggingBlockBackOnReportsDebuggingLeftOn() {
        val telephony = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        shadowOf(telephony).setSimState(0, TelephonyManager.SIM_STATE_ABSENT)
        config(enabled = true, block = false)
        val detector = SystemSettingsDetector(context, listener, repository) { 0L }
        detector.checkSettingsState()
        config(enabled = true, block = true)
        detector.checkSettingsState()

        assertEquals(listOf(ViolationType.ADB_ENABLED_FLIP, ViolationType.ADB_ENABLED_FLIP), events.map { it.violationType })
    }
}
