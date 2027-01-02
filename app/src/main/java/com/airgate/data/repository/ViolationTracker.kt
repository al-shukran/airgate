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
import androidx.core.content.edit
import com.airgate.domain.model.ScoringGroup
import com.airgate.domain.model.ViolationType

/**
 * Tracks per-violation-type breach scoring: occurrence counts within a scoring
 * window, scoring-group daily point claims, alert notification rate limiting and
 * human-readable breach reasons.
 *
 * Every method that mutates a counter (a read-modify-write) is serialized on
 * [counterLock], which is shared by all instances in the process. Breach
 * processing runs concurrently — broadcast receivers on the main thread, the
 * audit handler thread, and the SafetyNet thread — and each component builds its
 * own repository, so a per-instance lock would not prevent those writers from
 * interleaving between a read and its write. The daily scoring-group point and
 * the alert cap are scarce, enforcement-critical resources: a lost update there
 * means a double-claimed point or a doubled alert.
 *
 * The scoring-point claim dates, occurrence counts and alert limits are
 * protected values ([ProtectedPrefsStore]): an edited, deleted or unreadable one
 * latches tamper and reads as absent, which never suppresses a point or an
 * alert. Installs from earlier builds kept them as plain preferences; [migrate]
 * moves those values over unchanged, and once it has run plain values are never
 * read again.
 *
 * Windows are measured on the [MonotonicClock], not the wall clock: moving the
 * device clock (itself a monitored breach) must neither re-open a group's daily
 * point nor freeze it. A claim persists the clock anchor so its window survives
 * a reboot. Timestamps written by earlier builds are wall-clock values, far
 * above any monotonic reading; their age is taken from the wall clock on
 * every read until a new write replaces them (so a wall-clock change still
 * moves them until then), and one that lies in the future counts as expired.
 */
internal class ViolationTracker(
    private val prefs: SharedPreferences,
    private val store: ProtectedPrefsStore,
    private val clock: MonotonicClock,
    private val wallClock: () -> Long = { System.currentTimeMillis() },
    private val streakProvider: () -> Int
) {
    companion object {
        private const val PREFIX_VT_TIMESTAMP = "protected_vt_last_timestamp_"
        private const val PREFIX_VT_COUNT = "protected_vt_count_"
        private const val PREFIX_SCORING_GROUP_DATE = "protected_sg_date_"
        private const val PREFIX_VT_REASON = "protected_vt_reason_"

        private const val ONE_DAY_MS = 24 * 60 * 60 * 1000L

        private const val ALERT_COUNT_PREFIX = "protected_alert_count_"
        private const val ALERT_TIMESTAMP_PREFIX = "protected_alert_timestamp_"

        /** Plain keys of earlier builds, by the protected prefix that replaces each. */
        private val LEGACY_PREFIXES = mapOf(
            PREFIX_VT_TIMESTAMP to "vt_last_timestamp_",
            PREFIX_VT_COUNT to "vt_count_",
            PREFIX_SCORING_GROUP_DATE to "sg_date_",
            ALERT_COUNT_PREFIX to "alert_count_",
            ALERT_TIMESTAMP_PREFIX to "alert_timestamp_",
            PREFIX_VT_REASON to "vt_reason_"
        )

        /** Written with the first protected records: from then on plain records are never read. */
        private const val KEY_MIGRATED = "violation_records_protected"

        /** No monotonic reading reaches this (about 31 years of uptime); wall-clock timestamps since 2001 are above it. */
        private const val LEGACY_WALL_CLOCK_FLOOR = 1_000_000_000_000L
        private const val NONE = Long.MIN_VALUE

        /**
         * Process-wide monitor serializing every counter read-modify-write in
         * this tracker. Pure reads do not take the lock: they observe a
         * committed state because each write happens entirely inside the lock.
         */
        private val counterLock = Any()
    }

    /**
     * Records the occurrence of a breach for a specific Violation Type (VT).
     * The VT count increments on every call and resets once the scoring window
     * elapses. This is a pure audit record — it never touches the scoring-group
     * daily point, which is claimed separately via [claimScoringGroupPoint] only
     * for escalation-tier events.
     */
    fun recordVtBreach(violationType: ViolationType, windowMs: Long = ONE_DAY_MS) {
        synchronized(counterLock) {
            val now = clock.now()
            val vtKey = violationType.name

            // Track occurrence count within the current scoring window.
            // The counter is reset when the window elapses and saturates at Int.MAX_VALUE,
            // so it can never grow without bound across many 10s polls.
            // Not counted while the stored count cannot be read.
            val (currentCount, lastTimestamp) = ProtectedPrefsStore.readNow {
                readInt("$PREFIX_VT_COUNT$vtKey") to readLong("$PREFIX_VT_TIMESTAMP$vtKey")
            } ?: return

            val isVtDebounced = ageMs(lastTimestamp, now) < windowMs
            val newCount = if (isVtDebounced) {
                if (currentCount == Int.MAX_VALUE) Int.MAX_VALUE else currentCount + 1
            } else 1
            val changes = mutableListOf("$PREFIX_VT_COUNT$vtKey" to newCount.toString())
            if (!isVtDebounced) changes += "$PREFIX_VT_TIMESTAMP$vtKey" to now.toString()
            write(changes)
        }
    }

    /**
     * Claims the scoring group's single daily point for the given Violation Type.
     * Returns true only when this is the first claim from the group within the
     * scoring window (the daily point is consumed); later claims in the same
     * window return false. Only escalation-tier events call this, so a benign
     * record-only event can never spend the point that drives the wipe streak.
     * A claim that cannot be read or stored now is not made (false). [with] is
     * stored in the same write: the claim and what it counts for, or neither.
     */
    fun claimScoringGroupPoint(
        violationType: ViolationType,
        windowMs: Long = ONE_DAY_MS,
        with: List<Pair<String, String>> = emptyList()
    ): Boolean = claimScoringGroupPointCommitted(violationType, windowMs, with) != null

    /** Like [claimScoringGroupPoint], returning the raw stored bytes the claim's write committed, or null when no point was claimed. */
    fun claimScoringGroupPointCommitted(
        violationType: ViolationType,
        windowMs: Long = ONE_DAY_MS,
        with: List<Pair<String, String>> = emptyList()
    ): Map<String, String>? {
        synchronized(counterLock) {
            val now = clock.now()
            val sgKey = violationType.scoringGroup.name
            val lastSgDate = ProtectedPrefsStore.readNow { readLong("$PREFIX_SCORING_GROUP_DATE$sgKey") } ?: return null
            val isSgDebounced = ageMs(lastSgDate, now) < windowMs
            if (!isSgDebounced) {
                // The claim's window must survive a reboot: anchor the clock at it.
                clock.persistNow()
                return write(with + ("$PREFIX_SCORING_GROUP_DATE$sgKey" to now.toString()))
            }
            return null
        }
    }

    /**
     * Checks if the active alert count for this VT has reached notificationsPerBreach limit.
     * Returns true if alarm display is allowed, false if rate-limited. Allowed,
     * storing nothing, while the stored limit cannot be read.
     */
    fun shouldTriggerAlarmAlert(violationType: ViolationType, maxAlerts: Int, tailMinutes: Int): Boolean {
        synchronized(counterLock) {
            val vtKey = violationType.name
            val alertCountKey = "$ALERT_COUNT_PREFIX$vtKey"
            val alertTimestampKey = "$ALERT_TIMESTAMP_PREFIX$vtKey"
            val now = clock.now()

            val (lastAlertTime, currentAlerts) = ProtectedPrefsStore.readNow {
                readLong(alertTimestampKey) to readInt(alertCountKey)
            } ?: return true
            val tailMs = tailMinutes * 60 * 1000L

            // If this is the first alert or tail window has elapsed, reset counter to 1 and fire
            if (lastAlertTime == NONE || ageMs(lastAlertTime, now) > tailMs) {
                write(listOf(alertCountKey to "1", alertTimestampKey to now.toString()))
                return true
            }

            // If under maxAlerts limit, increment counter and fire
            if (currentAlerts < maxAlerts) {
                write(listOf(alertCountKey to (currentAlerts + 1).toString(), alertTimestampKey to now.toString()))
                return true
            }

            // Exceeded notificationsPerBreach cap for this breach episode
            return false
        }
    }

    fun isScoringGroupClaimedToday(scoringGroup: ScoringGroup, windowMs: Long = ONE_DAY_MS): Boolean {
        if (streakProvider() == 0) return false
        val lastSgDate = readLong("$PREFIX_SCORING_GROUP_DATE${scoringGroup.name}")
        return ageMs(lastSgDate, clock.now()) < windowMs
    }

    /**
     * Milliseconds since [stored] on the monotonic timeline; [Long.MAX_VALUE]
     * (expired) when nothing is stored. A wall-clock timestamp from an earlier
     * build is aged on the wall clock until a new write replaces it; a future
     * one counts as expired.
     */
    private fun ageMs(stored: Long, now: Long): Long = when {
        stored == NONE -> Long.MAX_VALUE
        stored >= LEGACY_WALL_CLOCK_FLOOR && stored > now ->
            (wallClock() - stored).let { if (it < 0L) Long.MAX_VALUE else it }
        else -> (now - stored).coerceAtLeast(0L)
    }

    fun getVtCount(violationType: ViolationType): Int = readInt("$PREFIX_VT_COUNT${violationType.name}")

    fun setVtCount(violationType: ViolationType, count: Int) {
        synchronized(counterLock) {
            write(listOf("$PREFIX_VT_COUNT${violationType.name}" to count.coerceIn(0, Int.MAX_VALUE).toString()))
        }
    }

    /**
     * Persists the human-readable reason for the most recent occurrence of a
     * violation type so alarm sub-causes (e.g. "Dhizuku DO status lost or
     * revoked") are diagnosable after the fact.
     * Also recorded for suppressed alarms so owners can review what was blocked.
     */
    fun recordVtReason(violationType: ViolationType, reason: String) {
        synchronized(counterLock) { write(listOf("$PREFIX_VT_REASON${violationType.name}" to reason)) }
    }

    fun getVtReason(violationType: ViolationType): String? {
        val key = "$PREFIX_VT_REASON${violationType.name}"
        return if (migrated()) store.readProtectedValueOrNull(key) else prefs.all[legacyKeyOf(key)] as? String
    }

    fun getAllVtCounts(): Map<ViolationType, Int> {
        val map = mutableMapOf<ViolationType, Int>()
        ViolationType.values().forEach { vt ->
            val count = getVtCount(vt)
            if (count > 0) {
                map[vt] = count
            }
        }
        return map
    }

    /** Clears all scoring group timestamps, VT count records, and alert rate limiters. */
    fun reset() {
        synchronized(counterLock) {
            // The protected records leave the store's manifest in the same write,
            // so their absence is not read as deletion. Not yet migrated plain
            // records go too, so none can come back as a protected value.
            val pending = pendingMigration()
            if (pending == null || store.protectedPutAll(pending.entries)) store.removeProtected(*recordKeys().toTypedArray())
            prefs.edit {
                legacyKeys().forEach { remove(it) }
            }
        }
    }

    /**
     * Moves the plain records of earlier builds into protected ones, values
     * unchanged, together with the marker after which plain records are never
     * read. Runs once the store's integrity checks have run
     * ([ProtectedPrefsStore.ensureManifest]), so a write here never seals a
     * changed file. A move that fails keeps the plain records and is retried
     * by the next write.
     */
    fun migrate() {
        synchronized(counterLock) {
            val pending = pendingMigration() ?: return
            // A failed move is retried at the next open or write; it is not tamper.
            val moved = ProtectedPrefsStore.withoutTamperLatch { store.protectedPutAll(pending.entries) }
            if (moved) prefs.edit { pending.legacy.forEach { remove(it) } }
        }
    }

    /**
     * True once the marker was written through the store (it is in the
     * manifest). A plain value under the marker's name is not trusted.
     */
    private fun migrated(): Boolean = store.wasWritten(KEY_MIGRATED)

    private class Migration(val entries: List<Pair<String, String>>, val legacy: List<String>)

    /** The plain records still to move and the marker, or null once moved. */
    private fun pendingMigration(): Migration? {
        if (migrated()) return null
        val all = runCatching { prefs.all }.getOrDefault(emptyMap())
        val legacy = legacyKeys().filter { it in all }
        val moved = legacy.mapNotNull { key ->
            when (val value = all[key]) {
                is Number -> protectedKeyOf(key) to value.toString()
                is String -> protectedKeyOf(key) to value
                else -> null
            }
        }
        return Migration(moved + (KEY_MIGRATED to "1"), legacy)
    }

    /**
     * Persists [changes] as protected values, in one write with any plain records
     * still to move; the raw stored bytes committed, or null when refused. Refused
     * while it cannot be read whether plain records are left: they would later
     * replace the newer values.
     */
    private fun write(changes: List<Pair<String, String>>): Map<String, String>? {
        ProtectedPrefsStore.readNow { migrated() } ?: return null
        val pending = pendingMigration()
        val written = store.protectedPutAllCommitted(pending?.entries.orEmpty() + changes)
        if (written != null && pending != null) prefs.edit { pending.legacy.forEach { remove(it) } }
        return written
    }

    /** A protected record, or plain records until they were moved over. Absent or unreadable is [NONE]. */
    private fun readLong(key: String): Long =
        if (migrated()) {
            store.readProtectedValueOrNull(key)?.toLongOrNull() ?: NONE
        } else {
            (prefs.all[legacyKeyOf(key)] as? Number)?.toLong() ?: NONE
        }

    private fun readInt(key: String): Int =
        if (migrated()) {
            store.readProtectedValueOrNull(key)?.toIntOrNull() ?: 0
        } else {
            (prefs.all[legacyKeyOf(key)] as? Number)?.toInt() ?: 0
        }

    private fun legacyKeyOf(key: String): String {
        val prefix = LEGACY_PREFIXES.keys.first { key.startsWith(it) }
        return LEGACY_PREFIXES.getValue(prefix) + key.removePrefix(prefix)
    }

    private fun protectedKeyOf(legacyKey: String): String {
        val (prefix, legacyPrefix) = LEGACY_PREFIXES.entries.first { legacyKey.startsWith(it.value) }.toPair()
        return prefix + legacyKey.removePrefix(legacyPrefix)
    }

    /** Every protected record key: one per violation type, or per scoring group for the claim date. */
    private fun recordKeys(): List<String> =
        ScoringGroup.values().map { "$PREFIX_SCORING_GROUP_DATE${it.name}" } +
            ViolationType.values().flatMap { vt ->
                listOf(PREFIX_VT_COUNT, PREFIX_VT_TIMESTAMP, ALERT_COUNT_PREFIX, ALERT_TIMESTAMP_PREFIX, PREFIX_VT_REASON).map { it + vt.name }
            }

    private fun legacyKeys(): List<String> = recordKeys().map(::legacyKeyOf)
}
