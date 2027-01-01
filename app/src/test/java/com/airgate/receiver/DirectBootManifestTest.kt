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
 */package com.airgate.receiver

import android.content.Context
import android.content.Intent
import android.content.pm.ComponentInfo
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.service.LockedCountdownService
import com.airgate.service.WatchdogService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * After a restart, Android starts only direct-boot-aware components until the
 * first unlock. The boot receiver, the watchdog service and the components that
 * run a wipe countdown then are direct-boot aware, and the boot receiver gets
 * LOCKED_BOOT_COMPLETED; every other component reads credential-encrypted
 * storage and stays direct-boot unaware, so Android never starts it before that
 * storage can be read.
 */
@RunWith(AndroidJUnit4::class)
class DirectBootManifestTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val expectedDirectBootAware = setOf(
        BootReceiver::class.java.name,
        GraceWipeReceiver::class.java.name,
        LockedCountdownService::class.java.name,
        WatchdogService::class.java.name
    )

    @Suppress("DEPRECATION")
    private fun components(): List<ComponentInfo> {
        val flags = PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or PackageManager.MATCH_DIRECT_BOOT_AWARE or
            PackageManager.MATCH_DIRECT_BOOT_UNAWARE or PackageManager.MATCH_DISABLED_COMPONENTS
        val info = context.packageManager.getPackageInfo(context.packageName, flags)
        return listOfNotNull(info.activities, info.services, info.receivers, info.providers)
            .flatMap { it.toList() }
            .filter { it.name.startsWith("com.airgate.") }
    }

    @Test
    fun onlyTheBootPathComponentsAreDirectBootAware() {
        val all = components()
        // The 8 components the manifest declares: 2 activities, 2 services and 4 receivers.
        assertEquals(all.map { it.name }.toString(), 8, all.size)
        assertEquals(expectedDirectBootAware, all.filter { it.directBootAware }.map { it.name }.toSet())
    }

    @Test
    fun theLockedBootBroadcastReachesTheBootReceiver() {
        val receivers = context.packageManager.queryBroadcastReceivers(
            Intent(Intent.ACTION_LOCKED_BOOT_COMPLETED).setPackage(context.packageName),
            PackageManager.MATCH_ALL or PackageManager.MATCH_DIRECT_BOOT_AWARE or PackageManager.MATCH_DIRECT_BOOT_UNAWARE
        )

        assertTrue(receivers.any { it.activityInfo.name == BootReceiver::class.java.name })
    }
}
