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
import com.airgate.data.crypto.ClockAnchor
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
 *  - the [KEY_ANCHOR_BOOT] boot count of that boot, when the platform reports one,
 *    and the [KEY_ANCHOR_BOOT_ID] boot id, when it can be read.
 *
 * `now()` is `anchor + (elapsed - anchorElapsed)`. An anchor written in an
 * earlier boot (another boot id, or an elapsed reading that went backward)
 * is re-based to elapsed 0, so all time since this boot counts: time spent
 * after a reboot can never be dropped, and a reboot cannot stretch a deadline.
 * Time between the last persisted anchor and a power-off is not seen; callers
 * bound it with [checkpoint].
 *
 * The boot count is a global setting the shell can write, so it never decides
 * a reboot: a count changed within one boot would add the anchor's elapsed
 * reading a second time and move every deadline forward. The kernel's boot id
 * cannot be written; without it, only an elapsed reading that went backward is
 * a reboot.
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
 * The MAC does not reveal an older anchor put back with its own MAC, and the
 * anchor is plain, so the store's write generation does not cover it either.
 * A floor held outside the file ([ProtectedPrefsStore.clockFloor]) does: it is
 * raised after the anchor is on disk (every [FLOOR_STEP_MS] at checkpoints,
 * every [DEADLINE_FLOOR_STEP_MS] when a deadline is recorded), and a stored
 * anchor below it latches tamper and is replaced by it. An anchor put back from
 * less than one step earlier is not seen.
 *
 * While the file refuses writes, [persistNow] records the anchor outside it
 * ([ProtectedPrefsStore.refusedClockAnchor]), so a running deadline keeps its
 * time across a reboot then too. Each instance reads that record once and goes
 * on from it or from the stored anchor, whichever gives the later reading.
 *
 * The time sources are injectable so pure-JVM tests can simulate time passing
 * and a reboot by swapping in controllable providers.
 */
internal class MonotonicClock(
    private val prefs: SharedPreferences,
    private val bootCountProvider: () -> Int? = { null },
    private val store: ProtectedPrefsStore? = null,
    private val bootIdProvider: () -> String? = { null },
    private val elapsedRealtimeProvider: () -> Long = { SystemClock.elapsedRealtime() }
) {

    private companion object {
        const val KEY_ANCHOR = "monotonic_clock_anchor"
        const val KEY_ANCHOR_ELAPSED = "monotonic_clock_anchor_elapsed"
        const val KEY_ANCHOR_BOOT = "monotonic_clock_anchor_boot"
        const val KEY_ANCHOR_BOOT_ID = "monotonic_clock_anchor_boot_id"
        const val KEY_MAC = "monotonic_clock_anchor_mac"
        const val KEY_MAC_ON = "monotonic_clock_anchor_mac_on"
        const val NO_BOOT = -1

        /** How far the periodic checkpoint moves the clock floor at least, per raise. */
        const val FLOOR_STEP_MS = 15 * 60_000L

        /** The same for an anchor persisted with a deadline. */
        const val DEADLINE_FLOOR_STEP_MS = 60_000L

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

    /** The current monotonic reading, in milliseconds. Never goes backward within a boot. */
    fun now(): Long = reading().first

    /**
     * Persists the current reading as the anchor for a future boot. Called when
     * a deadline is recorded, so a reboot that resets the elapsed clock cannot
     * move that deadline backward. Kept outside the file when the file refuses it.
     */
    fun persistNow() = persist(DEADLINE_FLOOR_STEP_MS, keepRefused = true)

    /**
     * Persists the current reading. Called on every audit tick, so a reboot
     * loses at most the time since the last tick. Raises the clock floor less
     * often than [persistNow].
     */
    fun checkpoint() = persist(FLOOR_STEP_MS)

    /**
     * Runs [block] under the same lock as every reading and write, so no reading
     * sees the persisted anchor between a replaced key's loss store and the
     * rewrite of the anchor that follows it.
     */
    fun <T> underLock(block: () -> T): T = synchronized(lock) { block() }

    private fun persist(floorStepMs: Long, keepRefused: Boolean = false) {
        synchronized(lock) {
            val (value, elapsed) = reading()
            if (!write(value, elapsed)) return
            raiseFloor(value, floorStepMs)
            if (keepRefused) recordIfRefused(value, elapsed)
        }
    }

    /**
     * Records the anchor just written outside the file when the file refused it. On the
     * write thread: the empty commit fails while the anchor is only in memory. Not before
     * the earlier record was read: it may hold time the stored anchor does not.
     */
    private fun recordIfRefused(value: Long, elapsed: Long) {
        val store = store ?: return
        if (!refusedRead) return
        val refused = ClockAnchor(value, elapsed, bootIdProvider())
        SecurityStateRepository.writeAsync {
            if (!prefs.edit().commit()) store.recordRefusedClockAnchor(refused)
        }
    }

    // Read once per instance: later records are written from the readings of this process.
    private var refusedRead = false

    /** The anchor recorded outside the file, at the first reading that can read it; else null. */
    private fun refusedAnchor(): ClockAnchor? {
        val store = store ?: return null
        if (refusedRead) return null
        val read = store.refusedClockAnchor().getOrElse { return null }
        refusedRead = true
        return read
    }

    /** Writes the anchor; false when its MAC could not be computed and nothing was written. */
    private fun write(reading: Long, elapsed: Long): Boolean {
        anchor = reading
        anchorElapsed = elapsed
        val boot = bootCountProvider() ?: NO_BOOT
        val bootId = bootIdProvider()
        val mac = if (store == null) null else store.macOrNull(payload(reading, elapsed, boot, bootId)) ?: return false
        prefs.edit {
            putLong(KEY_ANCHOR, reading)
            putLong(KEY_ANCHOR_ELAPSED, elapsed)
            putInt(KEY_ANCHOR_BOOT, boot)
            if (bootId == null) remove(KEY_ANCHOR_BOOT_ID) else putString(KEY_ANCHOR_BOOT_ID, bootId)
            if (mac != null) putString(KEY_MAC, Base64.getEncoder().encodeToString(mac))
        }
        if (store == null) return true
        // Recorded after the first MAC'd anchor, once per install. Stored on
        // the write thread (a protected write generates a keystore key, and
        // readings run on the main thread); until it lands, readings of this
        // file already treat MACs as in use.
        if (macOn || prefs in markerQueued) return true
        // Unreadable now: asked again at the next persist.
        val recorded = ProtectedPrefsStore.readNow { store.wasWritten(KEY_MAC_ON) } ?: return true
        if (recorded) {
            macOn = true
            return true
        }
        markerQueued += prefs
        SecurityStateRepository.writeAsync {
            val stored = ProtectedPrefsStore.readNow { store.wasWritten(KEY_MAC_ON) } == true || store.protectedPutString(KEY_MAC_ON, "1")
            synchronized(lock) {
                // A failed write is tried again at the next persist.
                macOn = stored
                markerQueued -= prefs
            }
        }
        return true
    }

    /** The highest floor this instance read or raised. */
    private var floorRaised = 0L

    /**
     * Raises the clock floor held outside the file to [value] once that is at
     * least [stepMs] above the last floor: a keystore key per raise, so the
     * periodic checkpoint raises it only every [FLOOR_STEP_MS]. On the write
     * thread, and only after the anchor is on disk: a floor ahead of the
     * stored anchor would read as an older anchor put back.
     */
    private fun raiseFloor(value: Long, stepMs: Long) {
        val store = store ?: return
        if (value <= floorRaised || value - floorRaised < stepMs) return
        floorRaised = value
        SecurityStateRepository.writeAsync {
            if (prefs.edit().commit()) store.recordClockFloor(value)
        }
    }

    // Checked at the first reading of each instance: while an instance runs,
    // its own anchor already wins over a lower stored one.
    private var floorChecked = false

    /**
     * The clock floor when the stored anchor is below it, else null. A stored
     * anchor below the floor is an older anchor put back (its MAC still
     * verifies): the tamper flag is latched.
     */
    private fun rolledBackFloor(storedAnchor: Long): Long? {
        val store = store ?: return null
        if (floorChecked) return null
        // A floor that cannot be read now is checked at the next reading.
        val read = store.clockFloor().getOrElse { return null }
        floorChecked = true
        val floor = read ?: return null
        floorRaised = maxOf(floorRaised, floor)
        if (floor <= storedAnchor) return null
        ProtectedPrefsStore.markTampered()
        return floor
    }

    private var macOn = false

    // Anchors from before the boot id have no id in their MAC and still verify.
    private fun payload(anchor: Long, elapsed: Long, boot: Int, bootId: String?) =
        ("$KEY_MAC|$anchor|$elapsed|$boot" + (bootId?.let { "|$it" } ?: "")).toByteArray(Charsets.UTF_8)

    /** The persisted (anchor, elapsed, boot, boot id) values. */
    private data class Persisted(val anchor: Long, val elapsed: Long, val boot: Int, val bootId: String?, val mac: String?)

    // The last persisted values checked, so a reading runs the MAC check only
    // after they changed.
    private var checked: Persisted? = null

    private fun persisted(): Persisted {
        val values = Persisted(
            runCatching { prefs.getLong(KEY_ANCHOR, 0L) }.getOrDefault(0L),
            runCatching { prefs.getLong(KEY_ANCHOR_ELAPSED, 0L) }.getOrDefault(0L),
            runCatching { prefs.getInt(KEY_ANCHOR_BOOT, NO_BOOT) }.getOrDefault(NO_BOOT),
            runCatching { prefs.getString(KEY_ANCHOR_BOOT_ID, null) }.getOrNull(),
            runCatching { prefs.getString(KEY_MAC, null) }.getOrNull()
        )
        if (store != null && values != checked) {
            // A check the Keystore could not run is no verdict: the next reading runs it again.
            val tampered = isTampered(store, values)
            if (tampered != null) checked = values
            if (tampered == true) ProtectedPrefsStore.markTampered()
        }
        return values
    }

    /** Null when the Keystore could not check it now. */
    private fun isTampered(store: ProtectedPrefsStore, values: Persisted): Boolean? {
        // While a replaced key's loss is not stored, the anchor may still be the
        // one written under the old key: no check can tell tamper from it.
        if (store.isLossUnstored()) return null
        // Once MACs are in use, every persisted anchor carries one.
        if (values.mac == null) {
            return macOn || prefs in markerQueued ||
                (ProtectedPrefsStore.readNow { store.wasWritten(KEY_MAC_ON) } ?: return null)
        }
        val expected = store.macOrNull(payload(values.anchor, values.elapsed, values.boot, values.bootId)) ?: return null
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
     * An anchor recorded outside the file ([refusedAnchor]) is re-based the same way
     * and adopted when its reading, not its anchor, is the later one.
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
        // An older anchor put back continues from the floor instead, counting
        // all time since boot, so it cannot move a deadline later.
        val floor = rolledBackFloor(persisted.anchor)
        if (floor != null && floor > effAnchor) {
            effAnchor = floor
            effElapsed = 0L
            adopted = false
            write(floor, 0L)
        }
        val refused = refusedAnchor()
        val elapsed = elapsedRealtimeProvider()
        if (adopted && effElapsed > 0L && isFromEarlierBoot(effElapsed, elapsed, persisted.bootId)) {
            write(effAnchor, 0L)
            effElapsed = 0L
        }
        if (elapsed < effElapsed) effElapsed = 0L
        if (refused != null) {
            val since = if (isFromEarlierBoot(refused.elapsed, elapsed, refused.bootId)) 0L else refused.elapsed
            if (refused.reading - since > effAnchor - effElapsed) {
                effAnchor = refused.reading
                effElapsed = since
                write(effAnchor, effElapsed)
            }
        }
        anchor = effAnchor
        anchorElapsed = effElapsed
        (effAnchor + (elapsed - effElapsed)) to elapsed
    }

    /**
     * Whether an anchor that the elapsed clock has not gone below was written in
     * an earlier boot: only a boot id says so. A reboot that is not seen (no boot
     * id, and the new boot already up longer than the anchor's elapsed reading)
     * loses at most that reading, so deadlines end later, never earlier.
     */
    private fun isFromEarlierBoot(persistedElapsed: Long, elapsed: Long, persistedBootId: String?): Boolean {
        if (elapsed < persistedElapsed) return true
        val currentBootId = bootIdProvider() ?: return false
        return persistedBootId != null && persistedBootId != currentBootId
    }
}
