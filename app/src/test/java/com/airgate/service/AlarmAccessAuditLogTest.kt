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
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuBinderWrapper
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.AppConfig
import com.airgate.domain.model.SecurityState
import com.airgate.engine.AlarmNotifier
import com.airgate.engine.ThreatEngine
import com.airgate.testutil.crypto.AndroidKeyStoreRule
import com.airgate.testutil.crypto.ShadowNotificationManagerWithFullScreenIntent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog

/**
 * Losing the alarm surface while armed raises one alarm on the next audit tick and logs
 * why, for each of the three accesses that make up canPostAlarmNotifications.
 */
@RunWith(AndroidJUnit4::class)
@Config(shadows = [ShadowNotificationManagerWithFullScreenIntent::class])
class AlarmAccessAuditLogTest {

    @get:Rule
    val androidKeyStoreRule = AndroidKeyStoreRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext<Context>()

    private val notificationManager: NotificationManager
        get() = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

    @Test
    fun revokingAppNotifications_raisesOneAlarmAndLogsTheReason() =
        assertOneAlarmAndLog("notifications", revoke = {
            shadowOf(notificationManager).setNotificationsEnabled(false)
        })

    @Test
    fun revokingFullScreenAccess_raisesOneAlarmAndLogsTheReason() =
        assertOneAlarmAndLog("full-screen", revoke = {
            shadowOf(ApplicationProvider.getApplicationContext<Application>())
                .denyPermissions("android.permission.USE_FULL_SCREEN_INTENT")
        })

    @Test
    fun loweringAlarmChannelImportance_raisesOneAlarmAndLogsTheReason() =
        assertOneAlarmAndLog("channel", revoke = { setAlarmChannel(NotificationManager.IMPORTANCE_LOW) })

    private fun assertOneAlarmAndLog(expectedReason: String, revoke: () -> Unit) {
        grantNotificationAndFullScreenAccess()
        val prefs = context.getSharedPreferences(
            "alarm_access_audit_${System.nanoTime()}", Context.MODE_PRIVATE
        )
        prefs.edit().clear().commit()
        val repository = SecurityStateRepository(
            prefs, null,
            { SecurityStateRepository.canPostAlarmNotifications(context) }
        )
        repository.savePin(
            byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6),
            PinManager.DEFAULT_ITERATIONS, PinManager.DEFAULT_ALGORITHM
        )
        assertTrue(repository.saveConfig(AppConfig(isEnabled = true, dryRunMode = true)).isEnabled)
        repository.setSecurityState(SecurityState.ARMED_COMPLIANT)

        val launches = mutableListOf<Int>()
        val warnings = mutableListOf<String>()
        val notifier = AlarmNotifier(
            context,
            notificationsAllowed = { notificationManager.areNotificationsEnabled() },
            postNotification = { _, _, _, _ -> },
            launchActivity = { _, _, _ -> launches.add(1) },
            logWarning = { warnings.add(it) },
            logError = { _, _ -> }
        )
        val dhizuku = DhizukuManager(context, Binder())
        val engine = ThreatEngine(context, repository, dhizuku, customWindowMs = 0L, alarmNotifier = notifier)
        val audit = PostureAudit(context, repository, dhizuku, engine, expectedSignatureHash = "x")

        ShadowLog.clear()
        audit.checkTamperOnly()
        assertTrue("no alarm while the access is granted", launches.isEmpty())
        assertTrue(
            "no loss is logged while the access is granted",
            ShadowLog.getLogsForTag("PostureAudit").isEmpty()
        )

        ShadowLog.clear()
        revoke()
        assertFalse(SecurityStateRepository.canPostAlarmNotifications(context))
        audit.checkTamperOnly()

        assertEquals("one alarm on the lost access", 1, launches.size)
        assertNotNull(repository.getPendingAlarm())
        assertEquals(0, repository.getStreak())
        assertTrue(
            "the audit logs the loss reason",
            ShadowLog.getLogsForTag("PostureAudit").any {
                it.msg.contains("Alarm notifications or full-screen alarms")
            }
        )
        assertTrue(
            "every alarm logs why the alarm surface is unavailable",
            warnings.any { it.contains("Alarm access unavailable") && it.contains(expectedReason) }
        )

        audit.checkTamperOnly()
        assertEquals("one alarm per loss", 1, launches.size)
        assertEquals(
            "the loss is logged once",
            1,
            ShadowLog.getLogsForTag("PostureAudit").count {
                it.msg.contains("Alarm notifications or full-screen alarms")
            }
        )
    }

    private class Binder : DhizukuBinderWrapper {
        override fun isPermissionGranted() = true
        override fun bindUserService(componentName: ComponentName, connection: Any) = true
        override fun setGlobalSetting(admin: ComponentName, key: String, value: String) = true
        override fun addUserRestriction(admin: ComponentName, key: String) = true
        override fun clearUserRestriction(admin: ComponentName, key: String) = true
        override fun wipeDevice(flags: Int) = true
    }

    private fun grantNotificationAndFullScreenAccess() {
        shadowOf(ApplicationProvider.getApplicationContext<Application>()).grantPermissions(
            "android.permission.POST_NOTIFICATIONS",
            "android.permission.USE_FULL_SCREEN_INTENT"
        )
        shadowOf(notificationManager).setNotificationsEnabled(true)
    }

    /** As the user does in system settings: an app cannot raise an existing channel itself. */
    private fun setAlarmChannel(importance: Int) {
        val channel = notificationManager.getNotificationChannel(AlarmNotifier.CHANNEL_ID)
        if (channel != null) {
            channel.importance = importance
        } else {
            notificationManager.createNotificationChannel(
                NotificationChannel(AlarmNotifier.CHANNEL_ID, "alarms", importance)
            )
        }
    }
}
