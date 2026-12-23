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

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.NotificationCompat
import com.airgate.MainActivity

private const val NOTIF_CHANNEL_ID = "airgate_watchdog_channel"
private const val NOTIF_ID = 1001

/** Moves this service to the foreground with the one notification both Airgate services share. */
internal fun Service.startForegroundWithWatchdogNotification() {
    // minSdk is 26 (O), so notification channels are always supported.
    val channel = NotificationChannel(
        NOTIF_CHANNEL_ID,
        "Airgate Watchdog Service",
        NotificationManager.IMPORTANCE_LOW
    ).apply {
        description = "Monitors device security posture and airgap state"
    }
    val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    manager.createNotificationChannel(channel)

    val pendingIntent = PendingIntent.getActivity(
        this, 0,
        Intent(this, MainActivity::class.java),
        PendingIntent.FLAG_IMMUTABLE
    )

    val notification = NotificationCompat.Builder(this, NOTIF_CHANNEL_ID)
        .setContentTitle("Airgate")
        .setContentText("Open Airgate to see the protection status")
        .setSmallIcon(android.R.drawable.ic_lock_lock)
        .setContentIntent(pendingIntent)
        .setOngoing(true)
        .build()

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        startForeground(
            NOTIF_ID,
            notification,
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        )
    } else {
        startForeground(NOTIF_ID, notification)
    }
}
