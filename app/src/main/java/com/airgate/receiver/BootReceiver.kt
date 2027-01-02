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
import com.airgate.data.repository.BootMarker
import com.airgate.engine.LockedCountdown
import com.airgate.service.WatchdogService

/**
 * Starts the watchdog at boot, at the first unlock and after an update. The
 * receiver is direct-boot aware: after a restart, before the first unlock,
 * only a running wipe countdown can be read (see [LockedCountdown]); the
 * watchdog itself starts at the first unlock.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        // After an update too: the watchdog reads the config on start, so stored
        // state from an earlier version is migrated without waiting for the app
        // to be opened.
        if (intent.action !in ACTIONS) return
        // A boot broadcast proves Airgate was not force stopped at this boot; a
        // start without a marker for this boot is how a force stop across a reboot is found.
        if (intent.action in BOOT_ACTIONS) BootMarker(context).record()
        if (LockedCountdown.isUserUnlocked(context)) {
            WatchdogService.startService(context)
            return
        }
        val pendingResult: PendingResult? = goAsync()
        LockedCountdown.background(Runnable {
            try {
                LockedCountdown.run(context)
            } finally {
                pendingResult?.finish()
            }
        })
    }

    private companion object {
        val ACTIONS = setOf(
            Intent.ACTION_LOCKED_BOOT_COMPLETED,
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_USER_UNLOCKED,
            Intent.ACTION_MY_PACKAGE_REPLACED
        )

        val BOOT_ACTIONS = setOf(
            Intent.ACTION_LOCKED_BOOT_COMPLETED,
            Intent.ACTION_BOOT_COMPLETED
        )
    }
}
