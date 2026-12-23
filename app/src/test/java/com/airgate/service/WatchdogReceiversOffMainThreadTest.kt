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

package com.airgate.service

import android.app.Application
import android.content.Context
import android.content.Intent
import android.os.Looper
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.detector.RadioStateDetector
import com.airgate.detector.SystemSettingsDetector
import com.airgate.detector.UsbDetector
import com.airgate.domain.model.AppConfig
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.FakeAndroidKeyStore
import com.airgate.testutil.destroyAndWait
import com.airgate.testutil.drainProtectedWrites
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf

/**
 * The detectors registered by [WatchdogService] receive their broadcasts off the
 * main thread, so the config read their handling starts, which can store the
 * live-armed marker, never generates a keystore key on the main thread (#57).
 */
@RunWith(AndroidJUnit4::class)
class WatchdogReceiversOffMainThreadTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext<Context>()

    @After
    fun clearTamperLatch() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
    }

    @Test
    fun detectorsAreRegisteredWithABackgroundHandler() {
        val controller = Robolectric.buildService(WatchdogService::class.java).create()
        try {
            val detectors = shadowOf(context as Application).registeredReceivers.filter {
                it.broadcastReceiver is RadioStateDetector ||
                    it.broadcastReceiver is UsbDetector ||
                    it.broadcastReceiver is SystemSettingsDetector
            }
            assertEquals(3, detectors.size)
            detectors.forEach {
                val scheduler = it.scheduler
                assertNotNull("${it.broadcastReceiver} has no handler", scheduler)
                assertNotEquals("${it.broadcastReceiver} runs on the main thread", Looper.getMainLooper(), scheduler.looper)
            }
        } finally {
            controller.destroyAndWait()
        }
    }

    @Test
    fun aClockBroadcastStoresAMissingLiveArmedMarkerOffTheMainThread() {
        assertMarkerRepairedOffMain(Intent(Intent.ACTION_TIME_CHANGED))
    }

    @Test
    fun anAirplaneBroadcastStoresAMissingLiveArmedMarkerOffTheMainThread() {
        // Airplane mode on: the broadcast reads the config but reports nothing.
        Settings.Global.putInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 1)
        assertMarkerRepairedOffMain(Intent(Intent.ACTION_AIRPLANE_MODE_CHANGED))
    }

    private fun assertMarkerRepairedOffMain(broadcast: Intent) {
        val prefs = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        val repository = SecurityStateRepository(prefs)
        val pinManager = PinManager()
        val salt = pinManager.generateSalt()
        repository.savePin(pinManager.hashPin("246810", salt), salt, PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        // Live and armed; the alarm is off so the start-up audit raises nothing.
        val live = AppConfig(isEnabled = true, dryRunMode = false, deviceProtectionAlarmEnabled = false)
        assertEquals(live, repository.saveConfig(live))

        val controller = Robolectric.buildService(WatchdogService::class.java).create()
        try {
            val service = controller.get()
            // Let the start-up audit, which reads the config on the worker, finish.
            val idle = CountDownLatch(1)
            service.enqueueEnforcement(Runnable { idle.countDown() })
            assertTrue(idle.await(5, TimeUnit.SECONDS))
            drainProtectedWrites()

            // A new live config whose marker write failed: the service's next
            // config read has to store the marker.
            assertEquals(live.copy(wipeThreshold = 2), repository.saveConfig(live.copy(wipeThreshold = 2)))
            FakeAndroidKeyStore.Registry.keys.keys.removeAll { it.startsWith("AirgateLiveArmed") }
            FakeAndroidKeyStore.clearGeneratedOn()

            context.sendBroadcast(broadcast)
            val deadline = System.currentTimeMillis() + 5_000L
            while (FakeAndroidKeyStore.generatedOn().keys.none { it.startsWith("AirgateLiveArmed") } &&
                System.currentTimeMillis() < deadline
            ) {
                shadowOf(Looper.getMainLooper()).idle()
                Thread.sleep(20)
            }
            drainProtectedWrites()

            val generated = FakeAndroidKeyStore.generatedOn()
            assertTrue("the marker is stored: $generated", generated.keys.any { it.startsWith("AirgateLiveArmed") })
            val onMain = generated.filterValues { it == Looper.getMainLooper().thread }.keys
            assertTrue("keys generated on the main thread: $onMain", onMain.isEmpty())
        } finally {
            controller.destroyAndWait()
        }
    }
}
