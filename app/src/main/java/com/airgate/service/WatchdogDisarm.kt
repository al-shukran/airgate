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
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuManager
import com.airgate.policy.DevicePolicyEnforcer

/**
 * Side effects of pausing the watchdog: the periodic audit stops and Airgate's
 * own uninstall, force-stop and clear-storage blocks are lifted, so a paused or
 * reset app can be managed and removed again. The next audit after arming sets
 * the blocks again. Nothing changes while the stored settings are not paused: the
 * store can refuse a pause.
 */
object WatchdogDisarm {
    fun disarm(context: Context, managerFactory: (Context) -> DhizukuManager = { DhizukuManager(it) }) {
        val appContext = context.applicationContext
        // On the write thread: after the pause was saved, and before an arming
        // saved later schedules the audit again.
        SecurityStateRepository.writeAsync {
            if (!isPauseStored(appContext)) return@writeAsync
            SafetyNetScheduler.cancel(appContext)
            val dhizukuManager = managerFactory(appContext)
            // Each block is a Dhizuku binder transaction, which must not hold up the writes.
            Thread { runCatching { releaseBlocks(appContext, dhizukuManager) } }.start()
        }
    }

    /** True when the stored settings can be read and say paused. Reads the Keystore, so never on the main thread. */
    internal fun isPauseStored(context: Context): Boolean =
        SecurityStateRepository(context.applicationContext).readConfig()?.isEnabled == false

    internal fun releaseBlocks(
        context: Context,
        dhizukuManager: DhizukuManager = DhizukuManager(context)
    ): Map<String, Boolean> = dhizukuManager.use {
        DevicePolicyEnforcer(context, it).applySelfProtection(blocked = false)
    }
}
