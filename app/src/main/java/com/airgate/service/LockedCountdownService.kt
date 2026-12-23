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

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import com.airgate.data.repository.LockedBootCountdown
import com.airgate.engine.LockedCountdown

/**
 * Saves the clock of a running wipe countdown every
 * [LockedBootCountdown.CHECKPOINT_MS] after a restart, until the watchdog runs
 * and does the same: the time the phone is on before the first unlock then
 * counts even when it restarts again before the countdown's alarm. It only
 * saves the clock; the alarm set by [LockedCountdown] runs the wipe.
 *
 * It is direct-boot aware and reads only the countdown record in
 * device-protected storage. It stops when no countdown with time left is
 * recorded.
 */
class LockedCountdownService : Service() {

    companion object {
        fun start(context: Context) {
            context.startForegroundService(Intent(context, LockedCountdownService::class.java))
        }
    }

    private lateinit var countdown: LockedBootCountdown
    private val handler = Handler(Looper.getMainLooper())
    private var lastStartId = 0

    private val checkpoint = object : Runnable {
        override fun run() {
            val remainingMs = countdown.pending()?.remainingMs ?: 0L
            if (remainingMs > 0L && !WatchdogService.isRunning) {
                handler.postDelayed(this, LockedBootCountdown.CHECKPOINT_MS)
            } else {
                // With the start id: a start not delivered yet keeps the service.
                stopSelf(lastStartId)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        startForegroundWithWatchdogNotification()
        countdown = LockedCountdown.countdownFactory(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        handler.removeCallbacks(checkpoint)
        checkpoint.run()
        return START_STICKY
    }

    override fun onDestroy() {
        super.onDestroy()
        handler.removeCallbacks(checkpoint)
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
