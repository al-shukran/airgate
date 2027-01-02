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
import android.os.PowerManager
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
 * protection data. The deadline on the clock of the credential-encrypted state
 * is kept too, to tell which countdown the record belongs to. Nothing else
 * leaves the credential-encrypted store.
 * Device-protected storage can be read from boot without the lock-screen
 * credential, so someone who can read Airgate's device-protected files on a
 * locked phone learns whether a wipe countdown runs, its mode and when it ends.
 *
 * The credential-encrypted state stays the source of truth: the repository
 * writes this record from it whenever the security state or the deadline
 * changes and at every watchdog start, and clears it when no countdown runs.
 * Only this record sees the time of a boot that ends before the first unlock,
 * so for the same countdown the smaller time left counts ([remainingOf]).
 *
 * While a countdown runs, its clock is saved every [CHECKPOINT_MS], before the
 * first unlock by [com.airgate.service.LockedCountdownService] and after it by
 * the watchdog. Each save keeps the CPU awake until the next one: a phone
 * asleep runs no save, and a restart right after it wakes would lose the time
 * it slept.
 *
 * The record has no MAC: a missing record only leaves the countdown to the
 * first unlock (as before this record existed), and changing it needs write
 * access to Airgate's private files, which also lets an attacker stop Airgate
 * outright. Its mode is checked against the mode kept in the Keystore with the
 * deadline before a passed deadline runs, so a changed flag does not turn a real
 * countdown simulated there.
 */
class LockedBootCountdown internal constructor(
    private val prefs: SharedPreferences,
    bootCountProvider: () -> Int?,
    elapsedRealtimeProvider: () -> Long = { SystemClock.elapsedRealtime() },
    private val keepAwake: () -> Unit = {},
    bootIdProvider: () -> String? = { null }
) {
    constructor(context: Context) : this(
        context.createDeviceProtectedStorageContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        { SecurityStateRepository.bootCount(context) },
        keepAwake = { keepAwake(context.applicationContext) },
        bootIdProvider = { SecurityStateRepository.bootId }
    )

    /**
     * A countdown that runs: [remainingMs] until its deadline (0 when it has passed).
     * [live] is null when its mode is not known (it is from an earlier version).
     */
    data class Pending(val remainingMs: Long, val live: Boolean?, val includeFrp: Boolean)

    private val clock = MonotonicClock(prefs, bootCountProvider, null, bootIdProvider, elapsedRealtimeProvider)

    /**
     * Records the countdown [wipeDeadline] (its deadline in the credential-encrypted
     * state) that ends [remainingMs] from now. A record of the same countdown
     * that ends sooner keeps its end: recording never extends a countdown.
     */
    fun record(wipeDeadline: Long, remainingMs: Long, live: Boolean?, includeFrp: Boolean) = synchronized(lock) {
        clock.persistNow()
        keepAwake()
        val end = clock.now() + minOf(remainingMs.coerceAtLeast(0L), remainingOf(wipeDeadline) ?: Long.MAX_VALUE)
        // Committed, not applied: a restart right after must find it.
        prefs.edit(commit = true) {
            putLong(KEY_DEADLINE, end)
            putLong(KEY_WIPE_DEADLINE, wipeDeadline)
            if (live != null) putBoolean(KEY_LIVE, live) else remove(KEY_LIVE)
            putBoolean(KEY_FRP, includeFrp)
        }
    }

    /**
     * Drops the record; true when it is gone from the file. Committed, so a
     * disarm followed at once by a restart never leaves it behind. A failed
     * commit still removes the keys in memory, so the commit runs even when
     * they are missing there: it writes the file again after a failure and
     * nothing when the file is current.
     */
    fun clear(): Boolean = synchronized(lock) {
        prefs.edit().remove(KEY_DEADLINE).remove(KEY_WIPE_DEADLINE).remove(KEY_LIVE).remove(KEY_FRP).commit()
    }

    /**
     * The mode recorded for the countdown [wipeDeadline], or null when the record
     * belongs to another countdown or holds no mode.
     */
    fun recordedLive(wipeDeadline: Long): Boolean? = synchronized(lock) {
        val recorded = runCatching { prefs.getLong(KEY_WIPE_DEADLINE, 0L) }.getOrDefault(0L)
        if (recorded != wipeDeadline) return@synchronized null
        runCatching { if (prefs.contains(KEY_LIVE)) prefs.getBoolean(KEY_LIVE, false) else null }.getOrNull()
    }

    /**
     * The deadline in the credential-encrypted state of the recorded countdown, or
     * null when no countdown is recorded. Pairs the record with the mode kept in the
     * Keystore with that deadline (`PrefsCrypto.wipeDeadlineLive`).
     */
    fun wipeDeadline(): Long? = synchronized(lock) {
        val end = runCatching { prefs.getLong(KEY_DEADLINE, 0L) }.getOrDefault(0L)
        if (end <= 0L) return@synchronized null
        runCatching { prefs.getLong(KEY_WIPE_DEADLINE, 0L) }.getOrDefault(0L).takeIf { it > 0L }
    }

    /**
     * The time left of the countdown [wipeDeadline], or null when the record is
     * missing or belongs to another countdown, so a record left from an earlier
     * countdown never shortens a new one.
     */
    fun remainingOf(wipeDeadline: Long): Long? = synchronized(lock) {
        val recorded = runCatching { prefs.getLong(KEY_WIPE_DEADLINE, 0L) }.getOrDefault(0L)
        val deadline = runCatching { prefs.getLong(KEY_DEADLINE, 0L) }.getOrDefault(0L)
        if (deadline <= 0L || recorded != wipeDeadline) null else (deadline - clock.now()).coerceAtLeast(0L)
    }

    /**
     * The running countdown, or null. Persists the clock, so the time since
     * boot is kept when the phone restarts again before the next reading.
     */
    fun pending(): Pending? = synchronized(lock) {
        val deadline = runCatching { prefs.getLong(KEY_DEADLINE, 0L) }.getOrDefault(0L)
        if (deadline <= 0L) return@synchronized null
        clock.persistNow()
        val remainingMs = (deadline - clock.now()).coerceAtLeast(0L)
        if (remainingMs > 0L) keepAwake()
        Pending(
            remainingMs = remainingMs,
            live = runCatching { if (prefs.contains(KEY_LIVE)) prefs.getBoolean(KEY_LIVE, false) else null }.getOrNull(),
            includeFrp = runCatching { prefs.getBoolean(KEY_FRP, false) }.getOrDefault(false)
        )
    }

    /** Persists the clock while a countdown runs, so a restart loses little of it. */
    fun checkpoint() = synchronized(lock) {
        pending()
    }

    companion object {
        /** How often the clock of a running countdown is saved: the most a restart can lose. */
        const val CHECKPOINT_MS = 10_000L

        /** Longer than [CHECKPOINT_MS], so the CPU stays awake from one save to the next. */
        private const val KEEP_AWAKE_MS = 3 * CHECKPOINT_MS

        private const val PREFS_NAME = "airgate_locked_boot"
        private const val KEY_DEADLINE = "countdown_deadline"
        private const val KEY_WIPE_DEADLINE = "countdown_wipe_deadline"
        private const val KEY_LIVE = "countdown_live"
        private const val KEY_FRP = "countdown_include_frp"
        private val lock = Any()

        /** One lock for the process, guarded by [lock]; it ends by itself after [KEEP_AWAKE_MS]. */
        internal var wakeLock: PowerManager.WakeLock? = null

        private fun keepAwake(context: Context) {
            // The countdown runs without it; only the time asleep before a restart would be lost.
            runCatching {
                val held = wakeLock ?: context.getSystemService(PowerManager::class.java)
                    .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "airgate:countdown")
                    .also { it.setReferenceCounted(false); wakeLock = it }
                held.acquire(KEEP_AWAKE_MS)
            }
        }
    }
}
