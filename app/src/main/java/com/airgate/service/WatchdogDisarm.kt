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
import com.airgate.dhizuku.DhizukuManager
import com.airgate.policy.DevicePolicyEnforcer

/**
 * Side effects of pausing the watchdog: the periodic audit stops and Airgate's
 * own uninstall, force-stop and clear-storage blocks are lifted, so a paused or
 * reset app can be managed and removed again. The next audit after arming sets
 * the blocks again.
 */
object WatchdogDisarm {
    fun disarm(context: Context) {
        val appContext = context.applicationContext
        SafetyNetScheduler.cancel(appContext)
        // Each block is a Dhizuku binder transaction, so never on the main thread.
        Thread { runCatching { releaseBlocks(appContext) } }.start()
    }

    internal fun releaseBlocks(
        context: Context,
        dhizukuManager: DhizukuManager = DhizukuManager(context)
    ): Map<String, Boolean> = dhizukuManager.use {
        DevicePolicyEnforcer(context, it).applySelfProtection(blocked = false)
    }
}
