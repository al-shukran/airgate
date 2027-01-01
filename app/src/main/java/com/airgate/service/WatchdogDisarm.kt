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
    private const val RETRY_PREFS = "watchdog_disarm_retry"
    private const val KEY_RETRY_PENDING = "pending"

    /** Builds the repository whose settings decide a disarm; replaced by tests. */
    internal var repositoryFactory: (Context) -> SecurityStateRepository = { SecurityStateRepository(it) }

    /** Builds the Device Owner manager a disarm uses; replaced by tests. */
    internal var managerFactory: (Context) -> DhizukuManager = { DhizukuManager(it) }

    fun disarm(context: Context, managerFactory: (Context) -> DhizukuManager = this.managerFactory) {
        val appContext = context.applicationContext
        // On the write thread: after the pause was saved, and before an arming
        // saved later schedules the audit again. Lifting the blocks runs here too,
        // so a later arming write comes after the lift and cannot be overtaken by it.
        SecurityStateRepository.writeAsync {
            val stored = repositoryFactory(appContext).readConfig()
            if (stored == null) {
                // Settings that cannot be read now are no armed settings: keep the
                // audit alarm and try again on a later audit tick.
                setRetryPending(appContext, true)
                return@writeAsync
            }
            setRetryPending(appContext, false)
            if (stored.isEnabled) return@writeAsync
            SafetyNetScheduler.cancel(appContext)
            runCatching { releaseBlocks(appContext, managerFactory(appContext)) }
        }
    }

    /** Runs a disarm that could not read the settings before: a paused audit tick tries it again. */
    internal fun retryIfPending(context: Context) {
        if (isRetryPending(context)) disarm(context)
    }

    internal fun isRetryPending(context: Context): Boolean =
        prefs(context).getBoolean(KEY_RETRY_PENDING, false)

    private fun setRetryPending(context: Context, pending: Boolean) {
        prefs(context).edit().putBoolean(KEY_RETRY_PENDING, pending).apply()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(RETRY_PREFS, Context.MODE_PRIVATE)

    /** True when the stored settings can be read and say paused. Reads the Keystore, so never on the main thread. */
    internal fun isPauseStored(context: Context): Boolean =
        repositoryFactory(context.applicationContext).readConfig()?.isEnabled == false

    internal fun releaseBlocks(
        context: Context,
        dhizukuManager: DhizukuManager = DhizukuManager(context)
    ): Map<String, Boolean> = dhizukuManager.use {
        DevicePolicyEnforcer(context, it).applySelfProtection(blocked = false)
    }
}
