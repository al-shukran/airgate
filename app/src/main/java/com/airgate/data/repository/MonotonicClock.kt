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

package com.airgate.data.repository

import android.content.SharedPreferences
import android.os.SystemClock
import androidx.core.content.edit
import java.security.MessageDigest
import java.util.Base64

/**
 * A wall clock that the user cannot change and that keeps running across
 * device reboots.
 *
 * Security deadlines such as the PIN brute-force lockout must not be tied to
 * the displayed clock: the wall clock "may jump backwards or forwards
 * unpredictably" ([android.os.SystemClock] docs), so an attacker holding the
 * device can roll it back to clear a lockout or cancel a wipe countdown.
 *
 * [SystemClock.elapsedRealtime] is guaranteed monotonic and cannot be adjusted
 * by the user, but it resets at every boot. This clock persists an anchor so a
 * post-reboot instance continues the previous timeline instead of restarting
 * at zero. Within one boot readings never go backward. After a reboot the
 * timeline resumes from the last persisted anchor plus the time since boot,
 * so readings taken between that anchor and the power-off are lost and can
 * repeat; [checkpoint] bounds that loss.
 *
 * Three values are persisted together:
 *  - the [KEY_ANCHOR] monotonic reading at the last [persistNow],
 *  - the [KEY_ANCHOR_ELAPSED] elapsed-realtime reading at that moment, and
 *  - the [KEY_ANCHOR_BOOT] boot count of that boot, when the platform reports one.
 *
 * `now()` is `anchor + (elapsed - anchorElapsed)`. An anchor written in an
 * earlier boot (another boot count, or an elapsed reading that went backward)
 * is re-based to elapsed 0, so all time since this boot counts: time spent
 * after a reboot can never be dropped, and a reboot cannot stretch a deadline.
 * Time between the last persisted anchor and a power-off is not seen; callers
 * bound it with [checkpoint].
 *
 * With a [store] (always in the app), each persist also stores a keyed MAC
 * of the three values ([KEY_MAC]), and the first one records in the store's
 * manifest, from the write thread, that MACs are in use ([KEY_MAC_ON]). An edited anchor (MAC
 * mismatch) or a deleted MAC latches the store's tamper flag, so moving the
 * timeline by a file edit reaches the tamper response. The values are still
 * adopted: dropping them would restart the timeline at boot and stretch every
 * running deadline. Only a definite mismatch or a missing MAC latches tamper;
 * a keystore failure never does: a write whose MAC cannot be computed is
 * skipped (the last anchor and its MAC stay), and a check that cannot run
 * adopts the values. Installs from before the MAC keep their plain values
 * and gain a MAC on the next persist.
 *
 * The time sources are injectable so pure-JVM tests can simulate time passing
 * and a reboot by swapping in controllable providers.
 */
internal class MonotonicClock(
    private val prefs: SharedPreferences,
    private val bootCountProvider: () -> Int? = { null },
    private val store: ProtectedPrefsStore? = null,
    private val elapsedRealtimeProvider: () -> Long = { SystemClock.elapsedRealtime() }
) {

    private companion object {
        const val KEY_ANCHOR = "monotonic_clock_anchor"
        const val KEY_ANCHOR_ELAPSED = "monotonic_clock_anchor_elapsed"
        const val KEY_ANCHOR_BOOT = "monotonic_clock_anchor_boot"
        const val KEY_MAC = "monotonic_clock_anchor_mac"
        const val KEY_MAC_ON = "monotonic_clock_anchor_mac_on"
        const val NO_BOOT = -1

        /**
         * Serializes every reading and write across all instances in the
         * process, so in-memory state and the persisted anchor are never read
         * half-updated by another thread.
         */
        val lock = Any()

        /** Files whose MAC marker is on the write thread, not stored yet; guarded by [lock]. */
        val markerQueued: MutableSet<SharedPreferences> = java.util.Collections.newSetFromMap(java.util.WeakHashMap())
    }

    // In-memory view of the last-persisted state, refreshed (and self-healed to
    // the latest values any instance has recorded) on every read so concurrent
    // instances all stay on one timeline. It always belongs to the current boot.
    private var anchor = 0L
    private var anchorElapsed = 0L
    private var lastPersistElapsed: Long? = null

    /** The current monotonic reading, in milliseconds. Never goes backward within a boot. */
    fun now(): Long = reading().first

    /**
     * Persists the current reading as the anchor for a future boot. Called when
     * a deadline is recorded, so a reboot that resets the elapsed clock cannot
     * move that deadline backward.
     */
    fun persistNow() {
        synchronized(lock) {
            val (value, elapsed) = reading()
            write(value, elapsed)
        }
    }

    /**
     * Persists the current reading when this instance has not done so for
     * [minIntervalMs]. Called periodically so a reboot loses at most that much
     * time.
     */
    fun checkpoint(minIntervalMs: Long) {
        synchronized(lock) {
            val last = lastPersistElapsed
            if (last == null || elapsedRealtimeProvider() - last >= minIntervalMs) persistNow()
        }
    }

    private fun write(reading: Long, elapsed: Long) {
        anchor = reading
        anchorElapsed = elapsed
        lastPersistElapsed = elapsed
        val boot = bootCountProvider() ?: NO_BOOT
        if (store == null) {
            prefs.edit {
                putLong(KEY_ANCHOR, reading)
                putLong(KEY_ANCHOR_ELAPSED, elapsed)
                putInt(KEY_ANCHOR_BOOT, boot)
            }
            return
        }
        val mac = store.macOrNull(payload(reading, elapsed, boot)) ?: return
        prefs.edit {
            putLong(KEY_ANCHOR, reading)
            putLong(KEY_ANCHOR_ELAPSED, elapsed)
            putInt(KEY_ANCHOR_BOOT, boot)
            putString(KEY_MAC, Base64.getEncoder().encodeToString(mac))
        }
        // Recorded after the first MAC'd anchor, once per install. Stored on
        // the write thread (a protected write generates a keystore key, and
        // readings run on the main thread); until it lands, readings of this
        // file already treat MACs as in use.
        if (macOn || prefs in markerQueued) return
        if (store.wasWritten(KEY_MAC_ON)) {
            macOn = true
            return
        }
        markerQueued += prefs
        SecurityStateRepository.writeAsync {
            val stored = store.wasWritten(KEY_MAC_ON) || store.protectedPutString(KEY_MAC_ON, "1")
            synchronized(lock) {
                // A failed write is tried again at the next persist.
                macOn = stored
                markerQueued -= prefs
            }
        }
    }

    private var macOn = false

    private fun payload(anchor: Long, elapsed: Long, boot: Int) =
        "$KEY_MAC|$anchor|$elapsed|$boot".toByteArray(Charsets.UTF_8)

    /** The persisted (anchor, elapsed, boot) values. */
    private data class Persisted(val anchor: Long, val elapsed: Long, val boot: Int, val mac: String?)

    // The last persisted values checked, so a reading runs the MAC check only
    // after they changed.
    private var checked: Persisted? = null

    private fun persisted(): Persisted {
        val values = Persisted(
            runCatching { prefs.getLong(KEY_ANCHOR, 0L) }.getOrDefault(0L),
            runCatching { prefs.getLong(KEY_ANCHOR_ELAPSED, 0L) }.getOrDefault(0L),
            runCatching { prefs.getInt(KEY_ANCHOR_BOOT, NO_BOOT) }.getOrDefault(NO_BOOT),
            runCatching { prefs.getString(KEY_MAC, null) }.getOrNull()
        )
        if (store != null && values != checked) {
            checked = values
            if (isTampered(store, values)) ProtectedPrefsStore.markTampered()
        }
        return values
    }

    private fun isTampered(store: ProtectedPrefsStore, values: Persisted): Boolean {
        // Once MACs are in use, every persisted anchor carries one.
        if (values.mac == null) return macOn || prefs in markerQueued || store.wasWritten(KEY_MAC_ON)
        val expected = store.macOrNull(payload(values.anchor, values.elapsed, values.boot)) ?: return false
        val stored = runCatching { Base64.getDecoder().decode(values.mac) }.getOrNull() ?: return true
        return !MessageDigest.isEqual(expected, stored)
    }

    /**
     * The current (reading, elapsed) pair. The base is resolved before the
     * elapsed clock is sampled: an anchor seen here was written from a sample
     * taken no later than ours, so within a boot the elapsed reading is never
     * below the base. (Sampling first let a checkpoint written by another
     * thread in between look like a reboot and add the whole uptime.)
     *  - a later anchor persisted by a concurrent instance is adopted,
     *  - an adopted anchor from an earlier boot is re-based to elapsed 0 and
     *    persisted that way, so the time since boot is counted once and kept, and
     *  - an elapsed reading below the base can then only be a reset of the
     *    source, and re-bases to 0 too.
     */
    private fun reading(): Pair<Long, Long> = synchronized(lock) {
        var effAnchor = anchor
        var effElapsed = anchorElapsed
        var adopted = false
        val persisted = persisted()
        if (persisted.anchor > effAnchor) {
            effAnchor = persisted.anchor
            effElapsed = persisted.elapsed
            adopted = true
        }
        val elapsed = elapsedRealtimeProvider()
        if (adopted && effElapsed > 0L && isFromEarlierBoot(effElapsed, elapsed, persisted.boot)) {
            write(effAnchor, 0L)
            effElapsed = 0L
        }
        if (elapsed < effElapsed) effElapsed = 0L
        anchor = effAnchor
        anchorElapsed = effElapsed
        (effAnchor + (elapsed - effElapsed)) to elapsed
    }

    private fun isFromEarlierBoot(persistedElapsed: Long, elapsed: Long, persistedBoot: Int): Boolean {
        if (elapsed < persistedElapsed) return true
        val currentBoot = bootCountProvider() ?: return false
        return persistedBoot != NO_BOOT && persistedBoot != currentBoot
    }
}
