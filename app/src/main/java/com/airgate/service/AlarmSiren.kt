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
import android.media.AudioAttributes
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.util.Log

/**
 * The one owner of the alarm's siren and vibration in this process.
 *
 * [WatchdogService] installs the process's siren so the alarm is audible and vibrates even
 * when [com.airgate.ui.alarm.AlarmActivity] never comes up. Every alarm starts it through
 * [com.airgate.engine.AlarmNotifier], and the alarm screen delegates to the same instance
 * instead of starting a player of its own: while the siren runs, another start does nothing.
 * The sound and vibration side effects are injectable so the alarm flow is testable on the
 * JVM.
 */
class AlarmSiren(
    private val startSound: () -> Unit = {},
    private val stopSound: () -> Unit = {},
    private val startVibration: () -> Unit = {},
    private val stopVibration: () -> Unit = {}
) {
    @Volatile
    var isRunning: Boolean = false
        private set

    /** Starts the siren and the vibration pattern once; a second start while running is a no-op. */
    @Synchronized
    fun start() {
        if (isRunning) return
        isRunning = true
        runCatching { startSound() }.onFailure { log("Failed to start the alarm sound", it) }
        runCatching { startVibration() }.onFailure { log("Failed to start the alarm vibration", it) }
    }

    /** Stops the siren and the vibration if they are running. */
    @Synchronized
    fun stop() {
        if (!isRunning) return
        isRunning = false
        runCatching { stopSound() }.onFailure { log("Failed to stop the alarm sound", it) }
        runCatching { stopVibration() }.onFailure { log("Failed to stop the alarm vibration", it) }
    }

    companion object {
        private const val TAG = "AlarmSiren"

        @Volatile
        private var installed: AlarmSiren? = null

        /** The siren of the running watchdog service, or null when none is installed. */
        fun current(): AlarmSiren? = installed

        /**
         * The process's siren: the one the watchdog service installed, or a new platform-backed
         * one when the alarm screen opens before the service exists.
         */
        @Synchronized
        fun obtain(context: Context): AlarmSiren =
            installed ?: platform(context).also { installed = it }

        /** Installs the process's single siren (null removes it). */
        @Synchronized
        internal fun install(siren: AlarmSiren?) {
            installed = siren
        }

        /** Removes [siren] if it is still the installed one. */
        @Synchronized
        internal fun uninstall(siren: AlarmSiren) {
            if (installed === siren) installed = null
        }

        /** A siren backed by the platform alarm player and vibrator. */
        fun platform(context: Context): AlarmSiren {
            val app = context.applicationContext ?: context
            var player: MediaPlayer? = null
            var vibrator: Vibrator? = null
            return AlarmSiren(
                startSound = {
                    val alarmUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                        ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
                    player = MediaPlayer().apply {
                        setDataSource(app, alarmUri)
                        setAudioAttributes(
                            AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_ALARM)
                                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                                .build()
                        )
                        isLooping = true
                        prepare()
                        start()
                    }
                },
                stopSound = {
                    runCatching { player?.stop() }
                    runCatching { player?.release() }
                    player = null
                },
                startVibration = {
                    val target = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        (app.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager)?.defaultVibrator
                    } else {
                        @Suppress("DEPRECATION")
                        app.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
                    }
                    vibrator = target
                    target?.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 500, 200, 500), 0))
                },
                stopVibration = {
                    runCatching { vibrator?.cancel() }
                    vibrator = null
                }
            )
        }

        private fun log(message: String, error: Throwable) {
            try {
                Log.w(TAG, message, error)
            } catch (_: RuntimeException) {
                // Unmocked Log in JVM tests — logging is best-effort.
            }
        }
    }
}
