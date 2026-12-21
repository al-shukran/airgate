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

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.receiver.SafetyNetReceiver
import kotlin.math.max

/**
 * Schedules the periodic SafetyNet / posture audit via AlarmManager.
 * A one-shot exact alarm is re-armed after each fire so config changes
 * (interval, enabled state) take effect on the next cycle.
 *
 * Every call sets the alarm: whether one is pending cannot be read back. A
 * PendingIntent stays registered after its alarm fired or was deleted (revoking
 * "Alarms & reminders" deletes it and restarts the app), so a registered
 * PendingIntent does not mean a pending alarm. The due time is stored instead:
 * a service start sets the alarm at the earlier of the stored due time and one
 * interval from now, so a restart or a re-grant of exact alarms never postpones
 * the next audit, and the alarm's own receiver re-arms with `rearm = true` at
 * one interval from now. Setting an
 * alarm for the same PendingIntent replaces any existing one. A due time left
 * from an earlier boot can only make the next audit run sooner.
 */
object SafetyNetScheduler {

    private const val REQUEST_CODE = 4001
    private const val MIN_INTERVAL_MS = 30_000L
    private const val PREFS_NAME = "airgate_safety_net"
    private const val KEY_DUE_ELAPSED = "due_elapsed"

    fun schedule(context: Context, rearm: Boolean = false) {
        val repository = SecurityStateRepository(context.applicationContext)
        val config = repository.getConfig()
        if (!config.isEnabled) return

        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return

        val intervalMs = max(config.safetyNetIntervalMinutes * 60_000L, MIN_INTERVAL_MS)
        // Elapsed realtime, not the wall clock: moving the device clock must not
        // postpone the safety net.
        val prefs = prefs(context)
        val next = android.os.SystemClock.elapsedRealtime() + intervalMs
        val triggerAt = if (rearm) next else minOf(next, prefs.getLong(KEY_DUE_ELAPSED, Long.MAX_VALUE))
        prefs.edit().putLong(KEY_DUE_ELAPSED, triggerAt).apply()
        val pendingIntent = pendingIntent(context)
        try {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S &&
                !alarmManager.canScheduleExactAlarms()
            ) {
                alarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pendingIntent)
            } else {
                alarmManager.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pendingIntent)
            }
        } catch (e: Exception) {
            runCatching { alarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pendingIntent) }
        }
    }

    fun cancel(context: Context) {
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        alarmManager.cancel(pendingIntent(context))
        pendingIntent(context).cancel()
        prefs(context).edit().remove(KEY_DUE_ELAPSED).apply()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun pendingIntent(context: Context): PendingIntent {
        val intent = Intent(context, SafetyNetReceiver::class.java).apply {
            action = SafetyNetReceiver.ACTION
        }
        return PendingIntent.getBroadcast(
            context, REQUEST_CODE, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }
}
