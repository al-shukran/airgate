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

package com.airgate

import android.Manifest
import android.app.Activity
import android.app.admin.DeviceAdminReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.view.WindowManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.service.WatchdogService
import com.airgate.ui.alarm.AlarmActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric

/**
 * Protections in the merged manifest and in the activities: app data stays out of
 * backups, the alarm and the watchdog accept no outside callers, and the alarm and
 * the main screen block screenshots and screen recording.
 */
@RunWith(AndroidJUnit4::class)
class ManifestProtectionTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Test
    fun appDataIsExcludedFromBackup() {
        assertEquals(0, context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)
    }

    @Test
    fun appCannotBeActivatedAsDeviceAdmin() {
        // Device-owner work goes through Dhizuku, so no receiver of this app may be offered as a device admin.
        val receivers = context.packageManager
            .getPackageInfo(context.packageName, PackageManager.GET_RECEIVERS).receivers.orEmpty()
        assertTrue("the merged manifest's receivers must be visible", receivers.isNotEmpty())
        assertEquals(
            emptyList<String>(),
            receivers.filter { it.permission == Manifest.permission.BIND_DEVICE_ADMIN }.map { it.name }
        )
        val listed = context.packageManager.queryBroadcastReceivers(
            Intent(DeviceAdminReceiver.ACTION_DEVICE_ADMIN_ENABLED).setPackage(context.packageName), 0
        )
        assertEquals(emptyList<String>(), listed.map { it.activityInfo.name })
    }

    @Test
    fun alarmActivityAndWatchdogServiceAreNotExported() {
        val alarm = context.packageManager.getActivityInfo(ComponentName(context, AlarmActivity::class.java), 0)
        val service = context.packageManager.getServiceInfo(ComponentName(context, WatchdogService::class.java), 0)
        assertFalse(alarm.exported)
        assertFalse(service.exported)
    }

    @Test
    fun alarmActivitySetsFlagSecure() {
        val intent = Intent(context, AlarmActivity::class.java)
            .putExtra("breach_category", "Wireless")
            .putExtra("breach_description", "Network connection detected")
            .putExtra("is_countdown", false)
        val activity = Robolectric.buildActivity(AlarmActivity::class.java, intent).setup().get()
        assertFlagSecure(activity)
    }

    @Test
    fun mainActivitySetsFlagSecure() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        assertFlagSecure(activity)
    }

    private fun assertFlagSecure(activity: Activity) {
        assertTrue(
            "${activity.javaClass.simpleName} must block screenshots and screen recording",
            (activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        )
    }
}
