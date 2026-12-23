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

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.detector.UsbDetector
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.ViolationType
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.destroyAndWait
import com.airgate.testutil.drainProtectedWrites
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.shadows.ShadowNetworkInfo

/**
 * A validated network or a USB data session that comes up while the watchdog
 * is paused, and stays up, is reported once the watchdog is armed again. The
 * network callback and the USB_STATE broadcast deliver such a steady state
 * only once, while the watchdog drops it.
 */
@RunWith(AndroidJUnit4::class)
class PausedSessionReplayTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private lateinit var repository: SecurityStateRepository

    @After
    fun tearDown() {
        ProtectedPrefsStore.consumeProcessTamperFlag()
        context.removeStickyBroadcast(Intent(UsbDetector.ACTION_USB_STATE))
    }

    private fun freshRepository(enabled: Boolean) {
        val prefs = context.getSharedPreferences("airgate_secure_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        ProtectedPrefsStore.consumeProcessTamperFlag()
        repository = SecurityStateRepository(prefs)
        repository.savePin(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6), PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM)
        arm(enabled)
    }

    private fun arm(enabled: Boolean) {
        repository.saveConfig(AppConfig(isEnabled = enabled, dryRunMode = true), armedPinVerified = true)
    }

    private fun stickyMtp() {
        @Suppress("DEPRECATION")
        context.sendStickyBroadcast(
            Intent(UsbDetector.ACTION_USB_STATE)
                .putExtra(UsbDetector.USB_CONNECTED_EXTRA, true)
                .putExtra(UsbDetector.USB_CONFIGURED_EXTRA, true)
                .putExtra("mtp", true)
        )
    }

    /** A validated Wi-Fi network that comes up now and stays up: one callback delivery. */
    private fun validatedWifiComesUp() {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val caps = ShadowNetworkCapabilities.newInstance()
        shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
        shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val network = ShadowNetwork.newInstance(4242)
        val info = ShadowNetworkInfo.newInstance(
            NetworkInfo.DetailedState.CONNECTED, ConnectivityManager.TYPE_WIFI, 0, true, NetworkInfo.State.CONNECTED
        )
        shadowOf(cm).addNetwork(network, info)
        shadowOf(cm).setNetworkCapabilities(network, caps)
        val callbacks = shadowOf(cm).networkCallbacks
        assertTrue("the service registered a network callback", callbacks.isNotEmpty())
        callbacks.forEach { it.onCapabilitiesChanged(network, caps) }
    }

    private fun settle(service: WatchdogService) {
        val end = System.currentTimeMillis() + 1_000L
        while (System.currentTimeMillis() < end) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(20)
        }
        val idle = CountDownLatch(1)
        service.enqueueEnforcement(Runnable { idle.countDown() })
        assertTrue(idle.await(10, TimeUnit.SECONDS))
        drainProtectedWrites()
    }

    // Robolectric's SystemClock moves only when the main looper is advanced; the
    // audit thread's 10 s tick fires once that clock passes it.
    private fun advanceTicks(service: WatchdogService, n: Int) = repeat(n) {
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(10_500))
        Thread.sleep(500)
        settle(service)
    }

    private fun count(type: ViolationType) = repository.getVtCount(type)

    private fun start(): ServiceController<WatchdogService> =
        Robolectric.buildService(WatchdogService::class.java).create().startCommand(0, 1)

    @Test
    fun `a usb session that started while paused is reported once after arming`() {
        freshRepository(enabled = false)
        val controller = start()
        try {
            settle(controller.get())
            stickyMtp()
            settle(controller.get())
            assertEquals(0, count(ViolationType.USB_FUNCTION_NOT_NONE))

            arm(true)
            controller.startCommand(0, 2)
            advanceTicks(controller.get(), 3)

            assertEquals(1, count(ViolationType.USB_FUNCTION_NOT_NONE))
        } finally {
            controller.destroyAndWait()
        }
    }

    @Test
    fun `a validated network that came up while paused is reported once after arming`() {
        freshRepository(enabled = false)
        val controller = start()
        try {
            settle(controller.get())
            validatedWifiComesUp()
            settle(controller.get())
            assertEquals(0, count(ViolationType.VALIDATED_NETWORK))

            arm(true)
            controller.startCommand(0, 2)
            advanceTicks(controller.get(), 3)

            assertEquals(1, count(ViolationType.VALIDATED_NETWORK))
        } finally {
            controller.destroyAndWait()
        }
    }

    @Test
    fun `control - nothing dropped while paused, nothing replayed after arming`() {
        freshRepository(enabled = false)
        val controller = start()
        try {
            settle(controller.get())
            arm(true)
            advanceTicks(controller.get(), 2)

            assertEquals(0, count(ViolationType.USB_FUNCTION_NOT_NONE))
            assertEquals(0, count(ViolationType.VALIDATED_NETWORK))
        } finally {
            controller.destroyAndWait()
        }
    }
}
