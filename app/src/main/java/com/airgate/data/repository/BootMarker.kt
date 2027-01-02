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

import android.content.Context
import android.content.SharedPreferences
import java.util.WeakHashMap

/**
 * Records in device-protected storage that Airgate's boot receiver ran in the
 * current boot. The first audit check of a reboot consumes it: a normal reboot
 * is explained by the marker, while a boot with no marker for the current boot
 * (a force stop suppresses boot broadcasts, and Android does not start a
 * force-stopped app at boot) starts the self-tamper response while armed.
 * Device-protected storage is readable before the first unlock, so the marker
 * exists as soon as the boot receiver runs.
 *
 * The marker carries the boot identity (kernel boot id, else boot count) and
 * explains only that boot. A write the storage refuses is kept in memory for the
 * running process, read back from there, and tried again at every audit check;
 * no second file is used, because it would share the same storage.
 */
class BootMarker internal constructor(
    private val prefs: SharedPreferences,
    private val bootIdProvider: () -> String?,
    private val bootCountProvider: () -> Int?
) {
    constructor(context: Context) : this(
        context.createDeviceProtectedStorageContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        { SecurityStateRepository.bootId },
        { SecurityStateRepository.bootCount(context) }
    )

    private data class Marker(val bootId: String?, val bootCount: Int?)

    companion object {
        const val PREFS_NAME = "airgate_boot_marker"
        private const val KEY_PRESENT = "boot_marker"
        private const val KEY_BOOT_ID = "boot_marker_id"
        private const val KEY_BOOT_COUNT = "boot_marker_count"

        /** Markers whose write was refused, by preferences file. Guarded by itself. */
        private val pending = WeakHashMap<SharedPreferences, Marker>()

        /** Files whose consumed marker could not be cleared yet. Guarded by itself. */
        private val pendingClear = WeakHashMap<SharedPreferences, Boolean>()
    }

    private fun current(): Marker = Marker(bootIdProvider(), bootCountProvider())

    /**
     * Records that the boot receiver ran in this boot. A refused commit is kept in
     * memory for [storeUnstored] and read back by [matchesCurrentBoot].
     */
    fun record(): Boolean {
        val marker = current()
        synchronized(pendingClear) { pendingClear.remove(prefs) }
        if (write(marker)) {
            synchronized(pending) { pending.remove(prefs) }
            return true
        }
        synchronized(pending) { pending[prefs] = marker }
        return false
    }

    /** True when a marker for the current boot is present, without clearing it. */
    fun matchesCurrentBoot(): Boolean {
        val current = current()
        synchronized(pending) { pending[prefs] }?.let { if (matches(it, current)) return true }
        readMarker()?.let { if (matches(it, current)) return true }
        return false
    }

    /**
     * True when a marker for the current boot was present, and drops it so only
     * the first check of a boot treats the reboot as explained. Called only after
     * the post-reboot heartbeat is stored, so a refused heartbeat leaves the
     * marker for the next check.
     */
    fun consumeCurrentBoot(): Boolean {
        val current = current()
        var match = false
        val pendingMarker = synchronized(pending) { pending[prefs] }
        if (pendingMarker != null) {
            if (matches(pendingMarker, current)) match = true
            synchronized(pending) { pending.remove(prefs) }
        }
        val stored = readMarker()
        if (stored != null && matches(stored, current)) match = true
        if (match || pendingMarker != null) {
            if (clear()) {
                synchronized(pendingClear) { pendingClear.remove(prefs) }
            } else {
                synchronized(pendingClear) { pendingClear[prefs] = true }
            }
        }
        return match
    }

    /** Writes again a refused marker, or clears a consumed one, at the audit check. */
    fun storeUnstored() {
        val marker = synchronized(pending) { pending[prefs] }
        if (marker != null) {
            if (write(marker)) synchronized(pending) { pending.remove(prefs) }
        }
        val needClear = synchronized(pendingClear) { pendingClear.containsKey(prefs) }
        if (needClear) {
            if (clear()) synchronized(pendingClear) { pendingClear.remove(prefs) }
        }
    }

    private fun write(marker: Marker): Boolean = prefs.edit().apply {
        remove(KEY_PRESENT)
        remove(KEY_BOOT_ID)
        remove(KEY_BOOT_COUNT)
        putBoolean(KEY_PRESENT, true)
        marker.bootId?.let { putString(KEY_BOOT_ID, it) }
        marker.bootCount?.let { putInt(KEY_BOOT_COUNT, it) }
    }.commit()

    private fun clear(): Boolean = prefs.edit()
        .remove(KEY_PRESENT)
        .remove(KEY_BOOT_ID)
        .remove(KEY_BOOT_COUNT)
        .commit()

    private fun readMarker(): Marker? {
        val present = runCatching { prefs.getBoolean(KEY_PRESENT, false) }.getOrDefault(false)
        if (!present) return null
        val id = runCatching { prefs.getString(KEY_BOOT_ID, null) }.getOrNull()
        val count = runCatching {
            if (prefs.contains(KEY_BOOT_COUNT)) prefs.getInt(KEY_BOOT_COUNT, -1) else null
        }.getOrNull()
        return Marker(id, count)
    }

    /**
     * Same boot when both carry a comparable identity (kernel boot id first, then
     * boot count); a marker whose boot cannot be compared does not explain a boot.
     */
    private fun matches(marker: Marker, current: Marker): Boolean = when {
        marker.bootId != null && current.bootId != null -> marker.bootId == current.bootId
        marker.bootCount != null && current.bootCount != null -> marker.bootCount == current.bootCount
        else -> false
    }
}
