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
import com.airgate.domain.model.ViolationType

/**
 * Which of the signals added in an update are still exempt from scoring. On an
 * install updated from an earlier version, a hotspot or NFC already on at the
 * first armed start raises the alarm at every start, without a threat point,
 * until that radio was seen off once: the update itself never starts a wipe.
 *
 * One protected record per signal ends its exemption. A signal is exempt
 * unless the record is known to exist: a manifest that cannot be read leaves
 * the point waiting, never lost. An end whose write is refused is kept in
 * memory until it is stored, so the radio is scored from then on; [isExempt] is
 * null while the record cannot be read now, so the caller leaves the point
 * waiting.
 */
internal class UpdateExemptionStore(
    private val prefs: SharedPreferences,
    private val store: ProtectedPrefsStore
) {
    private companion object {
        const val ENDED = "1"
        val SIGNALS = setOf(ViolationType.WIFI_HOTSPOT_ENABLED, ViolationType.NFC_ENABLED)

        /**
         * Ends whose write was refused, by preferences file: every instance in the
         * process reads them until they are stored. Guarded by itself, never held
         * across keystore work.
         */
        private val unstored = java.util.WeakHashMap<SharedPreferences, MutableSet<String>>()

        fun keyOf(type: ViolationType) = "update_exemption_ended_${type.name}"
    }

    /** True while [type] stays exempt; null while its record cannot be read now. */
    fun isExempt(type: ViolationType): Boolean? {
        if (type !in SIGNALS) return false
        val key = keyOf(type)
        if (synchronized(unstored) { unstored[prefs]?.contains(key) } == true) return false
        return store.isRecordedOrUnknown(key)?.not()
    }

    /** [type] was seen off: its record ends the exemption, kept in memory until it is stored. */
    fun end(type: ViolationType) {
        if (type !in SIGNALS) return
        val key = keyOf(type)
        if (store.isRecordedOrUnknown(key) == true) {
            synchronized(unstored) { unstored[prefs]?.remove(key) }
            return
        }
        synchronized(unstored) { unstored.getOrPut(prefs) { mutableSetOf() }.add(key) }
        storeUnstored()
    }

    /**
     * A fresh install has no exemption, now or after a later update. True when
     * the records are stored; a refused write stays kept and is tried again.
     */
    fun endAll(): Boolean {
        synchronized(unstored) { unstored.getOrPut(prefs) { mutableSetOf() }.addAll(SIGNALS.map(::keyOf)) }
        return storeUnstored()
    }

    /** Writes again the ends whose write was refused; true when all are stored. */
    fun storeUnstored(): Boolean {
        val keys = synchronized(unstored) { unstored[prefs]?.toSet().orEmpty() }
        if (keys.isEmpty()) return true
        val recorded = keys.filter { store.isRecordedOrUnknown(it) == true }.toSet()
        val missing = keys - recorded
        if (recorded.isNotEmpty()) synchronized(unstored) { unstored[prefs]?.removeAll(recorded) }
        if (missing.isEmpty()) return true
        val stored = store.protectedPutAll(missing.map { it to ENDED })
        if (stored) synchronized(unstored) { unstored[prefs]?.removeAll(missing) }
        return stored
    }
}
