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

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.airgate.dhizuku.DhizukuManager
import com.airgate.service.PostureAudit
import com.airgate.service.SafetyNetScheduler

/**
 * Fires on each AlarmManager tick of the periodic posture audit.
 * Re-arms the next alarm (fresh config read each time) and runs the
 * full audit off the main thread, since it performs binder/file/query work.
 */
class SafetyNetReceiver : BroadcastReceiver() {

    companion object {
        const val ACTION = "com.airgate.action.SAFETY_NET_CHECK"

        /** Builds the manager each tick uses; replaced by tests. */
        internal var managerFactory: (Context) -> DhizukuManager = { DhizukuManager(it) }

        /**
         * Runs one posture audit and closes the Device Owner manager it used, so
         * each tick's transaction thread ends with the tick.
         */
        internal fun runAudit(
            context: Context,
            dhizukuManager: DhizukuManager = managerFactory(context)
        ): Boolean = dhizukuManager.use {
            PostureAudit(context, dhizukuManager = it).executeCheck()
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION) return
        val pendingResult = goAsync()
        val appContext = context.applicationContext
        Thread {
            try {
                // The fired alarm's PendingIntent is still registered, so the
                // plain schedule() would see it as pending and never re-arm.
                SafetyNetScheduler.schedule(appContext, rearm = true)
                runAudit(appContext)
            } catch (e: Exception) {
                // Never let an audit failure kill the alarm loop
            } finally {
                pendingResult.finish()
            }
        }.start()
    }
}
