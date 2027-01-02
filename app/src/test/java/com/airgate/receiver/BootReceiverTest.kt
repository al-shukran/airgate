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

package com.airgate.receiver

import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import android.os.UserManager
import androidx.test.core.app.ApplicationProvider
import com.airgate.engine.LockedCountdown
import com.airgate.service.WatchdogService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * The watchdog starts right after an update, so state stored by an earlier
 * version (such as a live config without its live-armed marker) is read and
 * migrated without waiting for the app to be opened or the next boot.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BootReceiverTest {

    private val context: Application
        get() = ApplicationProvider.getApplicationContext()

    @Test
    fun anUpdate_startsTheWatchdog() {
        BootReceiver().onReceive(context, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))

        assertEquals(WatchdogService::class.java.name, shadowOf(context).nextStartedService?.component?.className)
    }

    @Test
    fun theManifestDeliversTheUpdateBroadcast() {
        val receivers = context.packageManager.queryBroadcastReceivers(
            Intent(Intent.ACTION_MY_PACKAGE_REPLACED).setPackage(context.packageName),
            PackageManager.MATCH_ALL
        )

        assertTrue(receivers.any { it.activityInfo.name == BootReceiver::class.java.name })
    }

    @Test
    fun lockedBoot_startsTheWatchdog() {
        val background = LockedCountdown.background
        LockedCountdown.background = Runnable::run
        shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(false)
        try {
            BootReceiver().onReceive(context, Intent(Intent.ACTION_LOCKED_BOOT_COMPLETED))

            assertEquals(WatchdogService::class.java.name, shadowOf(context).nextStartedService?.component?.className)
        } finally {
            shadowOf(context.getSystemService(UserManager::class.java)).setUserUnlocked(true)
            LockedCountdown.background = background
        }
    }

    @Test
    fun unrelatedAction_startsNothing() {
        BootReceiver().onReceive(context, Intent("com.example.SOMETHING_ELSE"))

        assertNull(shadowOf(context).nextStartedService)
    }
}
