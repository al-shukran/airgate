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
 */package com.airgate.data.repository

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import androidx.core.content.edit

/**
 * The part of a running wipe countdown that Airgate keeps in device-protected
 * storage, so the countdown still fires after a restart while the phone stays
 * locked. Before the first unlock after a restart, credential-encrypted storage
 * (the settings, the Armed PIN and the enforcement state) cannot be read.
 *
 * Three facts are kept, and only while a countdown runs: its deadline, on a
 * clock of its own that resumes across restarts ([MonotonicClock]), whether
 * it is real or simulated, and whether a real wipe includes the reset
 * protection data. Nothing else leaves the credential-encrypted store.
 * Device-protected storage can be read from boot without the lock-screen
 * credential, so someone who can read Airgate's device-protected files on a
 * locked phone learns whether a wipe countdown runs, its mode and when it ends.
 *
 * The credential-encrypted state stays the source of truth: the repository
 * writes this record from it whenever the security state or the deadline
 * changes and at every watchdog start, and clears it when no countdown runs.
 * The record has no MAC: a missing record only leaves the countdown to the
 * first unlock (as before this record existed), and changing it needs write
 * access to Airgate's private files, which also lets an attacker stop Airgate
 * outright.
 */
class LockedBootCountdown internal constructor(
    private val prefs: SharedPreferences,
    bootCountProvider: () -> Int?,
    elapsedRealtimeProvider: () -> Long = { SystemClock.elapsedRealtime() },
    bootIdProvider: () -> String? = { null }
) {
    constructor(context: Context) : this(
        context.createDeviceProtectedStorageContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        { SecurityStateRepository.bootCount(context) },
        bootIdProvider = { SecurityStateRepository.bootId }
    )

    /** A countdown that runs: [remainingMs] until its deadline (0 when it has passed). */
    data class Pending(val remainingMs: Long, val live: Boolean, val includeFrp: Boolean)

    private val clock = MonotonicClock(prefs, bootCountProvider, null, bootIdProvider, elapsedRealtimeProvider)

    /** Records a countdown that ends [remainingMs] from now. */
    fun record(remainingMs: Long, live: Boolean, includeFrp: Boolean) = synchronized(lock) {
        clock.persistNow()
        // Committed, not applied: a restart right after must find it.
        prefs.edit(commit = true) {
            putLong(KEY_DEADLINE, clock.now() + remainingMs.coerceAtLeast(0L))
            putBoolean(KEY_LIVE, live)
            putBoolean(KEY_FRP, includeFrp)
        }
    }

    /** Drops the record; committed, so a disarm followed at once by a restart never leaves it behind. */
    fun clear() = synchronized(lock) {
        if (!prefs.contains(KEY_DEADLINE)) return@synchronized
        prefs.edit(commit = true) { remove(KEY_DEADLINE); remove(KEY_LIVE); remove(KEY_FRP) }
    }

    /**
     * The running countdown, or null. Persists the clock, so the time since
     * boot is kept when the phone restarts again before the next reading.
     */
    fun pending(): Pending? = synchronized(lock) {
        val deadline = runCatching { prefs.getLong(KEY_DEADLINE, 0L) }.getOrDefault(0L)
        if (deadline <= 0L) return@synchronized null
        clock.persistNow()
        Pending(
            remainingMs = (deadline - clock.now()).coerceAtLeast(0L),
            live = runCatching { prefs.getBoolean(KEY_LIVE, false) }.getOrDefault(false),
            includeFrp = runCatching { prefs.getBoolean(KEY_FRP, false) }.getOrDefault(false)
        )
    }

    /** Persists the clock while a countdown runs, so a restart loses little of it. */
    fun checkpoint() = synchronized(lock) {
        if (prefs.contains(KEY_DEADLINE)) clock.persistNow()
    }

    private companion object {
        const val PREFS_NAME = "airgate_locked_boot"
        const val KEY_DEADLINE = "countdown_deadline"
        const val KEY_LIVE = "countdown_live"
        const val KEY_FRP = "countdown_include_frp"
        val lock = Any()
    }
}
