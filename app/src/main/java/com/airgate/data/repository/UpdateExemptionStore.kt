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

import com.airgate.domain.model.ViolationType

/**
 * Which of the signals added in an update are still exempt from scoring. On an
 * install updated from an earlier version, a hotspot or NFC already on at the
 * first armed start raises the alarm at every start, without a threat point,
 * until that radio was seen off once: the update itself never starts a wipe.
 *
 * One protected record per signal ends its exemption. A signal is exempt
 * unless the record is known to exist: a record that could not be written, or
 * a manifest that cannot be read, leaves the exemption open and costs a point,
 * never a wipe.
 */
internal class UpdateExemptionStore(private val store: ProtectedPrefsStore) {

    fun isExempt(type: ViolationType): Boolean = type in SIGNALS && !store.isRecorded(keyOf(type))

    fun end(type: ViolationType) {
        if (isExempt(type)) store.protectedPutString(keyOf(type), ENDED)
    }

    /** A fresh install has no exemption, now or after a later update. */
    fun endAll() {
        store.protectedPutAll(SIGNALS.map { keyOf(it) to ENDED })
    }

    private fun keyOf(type: ViolationType) = "update_exemption_ended_${type.name}"

    private companion object {
        const val ENDED = "1"
        val SIGNALS = setOf(ViolationType.WIFI_HOTSPOT_ENABLED, ViolationType.NFC_ENABLED)
    }
}
