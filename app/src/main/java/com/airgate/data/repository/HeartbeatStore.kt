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
import java.util.WeakHashMap

/**
 * A stored watchdog heartbeat: when the audit check ran on the awake-time clock,
 * the write generation, the boot identity, and whether the periodic alarm audit
 * recorded it instead of the running watchdog service.
 */
data class Heartbeat(
    val timestamp: Long,
    val generation: Long,
    val bootId: String?,
    val bootCount: Int?,
    val fromAlarm: Boolean
)

/** What reading the stored heartbeat found. */
sealed class HeartbeatRead {
    /** A readable heartbeat. */
    data class Present(val heartbeat: Heartbeat) : HeartbeatRead()

    /** No heartbeat was ever stored: a first setup, an upgrade, or a cleared install. */
    data object Absent : HeartbeatRead()

    /** The Keystore failed now: no verdict on the stored heartbeat. */
    data object Unavailable : HeartbeatRead()

    /** The stored heartbeat was lost with a replaced Keystore key; the key-loss response covers it. */
    data object Lost : HeartbeatRead()

    /** A stored heartbeat was changed, deleted or damaged after one was recorded. */
    data object Tampered : HeartbeatRead()
}

/**
 * A gap or missing-marker verdict whose confirming heartbeat write the storage
 * refused. The verdict is kept in memory and tried again at every audit check,
 * so the response starts as soon as the storage accepts the heartbeat.
 */
sealed class HeartbeatVerdict {
    /** The generation of the heartbeat that showed the verdict. */
    abstract val previousGeneration: Long

    /** A gap longer than the allowed awake time while armed; [minutes] is the allowance shown in the reason. */
    data class Gap(override val previousGeneration: Long, val minutes: Long) : HeartbeatVerdict()

    /** A start after a reboot with no boot marker for the current boot while armed. */
    data class MissingBootMarker(override val previousGeneration: Long) : HeartbeatVerdict()
}

/**
 * Persists the watchdog heartbeat as a protected value of the state store, so
 * its keyed MAC, manifest and write generation guard it like the other stored
 * state: a changed, deleted or older heartbeat is tampering. The timestamp is on
 * the awake-time clock, which does not count deep sleep: a phone asleep writes
 * no heartbeat and is not an unexplained gap.
 *
 * A heartbeat write the storage refuses is kept in memory for every repository
 * of this process and read back from there, so the stale stored copy never looks
 * like a gap while the refusal lasts. The refused write is tried again at every
 * audit check; those repeats do not count toward the outage response, as with
 * other refused writes retried there. A write that confirms a gap or
 * missing-marker verdict keeps the verdict instead of the refused heartbeat, so
 * the next audit check still sees the earlier heartbeat and tries the verdict
 * again until the storage accepts the write.
 */
internal class HeartbeatStore(
    private val prefs: SharedPreferences,
    private val store: ProtectedPrefsStore,
    private val bootIdProvider: () -> String?,
    private val bootCountProvider: () -> Int?
) {
    companion object {
        /**
         * Awake time without a heartbeat that counts as an unexplained gap: two
         * minutes (12 missed audit checks). A normal process restart or crash
         * restarts well inside it; a reboot is told apart by its boot identity.
         */
        const val GAP_THRESHOLD_MS = 120_000L

        private const val KEY_HEARTBEAT = "watchdog_heartbeat"
        private const val NO_BOOT = -1
        private const val SEPARATOR = '|'

        /** The newest heartbeat whose write the storage refused, by preferences file. Guarded by itself. */
        private val pending = WeakHashMap<SharedPreferences, Heartbeat>()

        /** A verdict whose confirming heartbeat write was refused, by preferences file. Guarded by itself. */
        private val refusedVerdicts = WeakHashMap<SharedPreferences, HeartbeatVerdict>()

        /** Same boot when both carry comparable identity; no identity is treated as the same boot. */
        private fun sameBoot(aId: String?, aCount: Int?, bId: String?, bCount: Int?): Boolean = when {
            aId != null && bId != null -> aId == bId
            aCount != null && bCount != null -> aCount == bCount
            else -> true
        }
    }

    private fun pendingHeartbeat(): Heartbeat? = synchronized(pending) { pending[prefs] }

    /** The gap or missing-marker verdict waiting for its refused heartbeat write to be stored, if any. */
    fun refusedVerdict(): HeartbeatVerdict? = synchronized(refusedVerdicts) { refusedVerdicts[prefs] }

    private fun clearRefusedVerdict() {
        synchronized(refusedVerdicts) { refusedVerdicts.remove(prefs) }
    }

    /**
     * Reads and verifies the stored heartbeat. A missing or damaged value latches
     * the store's tamper flag; a Keystore failure is [HeartbeatRead.Unavailable]
     * and a value lost with a replaced key is [HeartbeatRead.Lost].
     */
    fun read(): HeartbeatRead {
        val raw = store.readRawPref(KEY_HEARTBEAT)
        if (raw == null) {
            val recorded = try {
                store.wasWrittenOrThrow(KEY_HEARTBEAT)
            } catch (e: CryptoUnavailableException) {
                return HeartbeatRead.Unavailable
            }
            if (recorded) {
                // Listed in the manifest but absent: deletion latches the tamper flag.
                try {
                    store.readProtectedValue(KEY_HEARTBEAT)
                } catch (e: CryptoUnavailableException) {
                    return HeartbeatRead.Unavailable
                }
                return HeartbeatRead.Tampered
            }
            return pendingHeartbeat()?.let { HeartbeatRead.Present(it) } ?: HeartbeatRead.Absent
        }
        val value = try {
            store.readProtectedValue(KEY_HEARTBEAT)
        } catch (e: CryptoUnavailableException) {
            return HeartbeatRead.Unavailable
        }
        if (value == null) {
            val lost = try {
                store.isLostValue(KEY_HEARTBEAT)
            } catch (e: CryptoUnavailableException) {
                return HeartbeatRead.Unavailable
            }
            return if (lost) HeartbeatRead.Lost else HeartbeatRead.Tampered
        }
        val stored = parse(value) ?: run {
            ProtectedPrefsStore.markTampered()
            return HeartbeatRead.Tampered
        }
        return HeartbeatRead.Present(newest(stored))
    }

    /** The stored heartbeat, or a newer one this boot produced whose write was refused in this process. */
    private fun newest(stored: Heartbeat): Heartbeat {
        val refused = pendingHeartbeat() ?: return stored
        val currentId = bootIdProvider()
        val currentCount = bootCountProvider()
        val refusedHere = sameBoot(refused.bootId, refused.bootCount, currentId, currentCount)
        val storedHere = sameBoot(stored.bootId, stored.bootCount, currentId, currentCount)
        return when {
            refusedHere && !storedHere -> refused
            refusedHere && storedHere && refused.generation >= stored.generation -> refused
            else -> stored
        }
    }

    /**
     * Stores a new heartbeat for [timestamp] with the next generation; returns it,
     * or null when the storage or the Keystore refused the write now. A refused
     * heartbeat is kept in memory for every repository of this process, read back
     * by [read], and written again by [storeUnstored] at every audit check.
     *
     * [verdict] is set when this write confirms a gap or missing-marker verdict
     * already found. On a refusal the verdict is kept for the next check instead
     * of the refused heartbeat, so [read] still sees the earlier heartbeat and
     * starts the response once the storage accepts the write.
     */
    fun record(
        timestamp: Long,
        previousGeneration: Long?,
        fromAlarm: Boolean,
        verdict: HeartbeatVerdict? = null
    ): Heartbeat? {
        val previous = pendingHeartbeat()
        val heartbeat = Heartbeat(
            timestamp = timestamp,
            generation = maxOf(previousGeneration ?: 0L, previous?.generation ?: 0L) + 1L,
            bootId = bootIdProvider(),
            bootCount = bootCountProvider(),
            fromAlarm = fromAlarm
        )
        synchronized(pending) { pending[prefs] = heartbeat }
        val entries = listOf(KEY_HEARTBEAT to encode(heartbeat))
        // A write tried again at every check does not count toward the outage
        // response, as with other refused writes retried there. An unreadable
        // store is still caught by the read above, which counts.
        val stored = ProtectedPrefsStore.withoutOutageCount {
            store.protectedPutAll(entries, undoRefused = true)
        }
        if (stored) {
            synchronized(pending) { if (pending[prefs] == heartbeat) pending.remove(prefs) }
            if (verdict != null) clearRefusedVerdict()
        } else if (verdict != null) {
            synchronized(pending) {
                if (pending[prefs] == heartbeat) {
                    if (previous != null) pending[prefs] = previous else pending.remove(prefs)
                }
            }
            synchronized(refusedVerdicts) { refusedVerdicts[prefs] = verdict }
        }
        return if (stored) heartbeat else null
    }

    /** Writes again a refused heartbeat at the audit check, without counting toward the outage response. */
    fun storeUnstored() {
        val heartbeat = pendingHeartbeat() ?: return
        val entries = listOf(KEY_HEARTBEAT to encode(heartbeat))
        val stored = ProtectedPrefsStore.withoutOutageCount { store.protectedPutAll(entries, undoRefused = true) }
        if (stored) synchronized(pending) { if (pending[prefs] == heartbeat) pending.remove(prefs) }
    }

    private fun encode(heartbeat: Heartbeat): String = listOf(
        heartbeat.timestamp.toString(),
        heartbeat.generation.toString(),
        heartbeat.bootId.orEmpty(),
        (heartbeat.bootCount ?: NO_BOOT).toString(),
        if (heartbeat.fromAlarm) "1" else "0"
    ).joinToString(SEPARATOR.toString())

    private fun parse(value: String): Heartbeat? {
        val parts = value.split(SEPARATOR)
        if (parts.size != 5) return null
        val timestamp = parts[0].toLongOrNull() ?: return null
        val generation = parts[1].toLongOrNull() ?: return null
        val bootId = parts[2].ifEmpty { null }
        val count = parts[3].toIntOrNull() ?: return null
        val fromAlarm = when (parts[4]) {
            "0" -> false
            "1" -> true
            else -> return null
        }
        return Heartbeat(timestamp, generation, bootId, count.takeIf { it != NO_BOOT }, fromAlarm)
    }
}
