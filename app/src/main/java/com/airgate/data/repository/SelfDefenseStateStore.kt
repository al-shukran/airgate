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

/**
 * Persistence of self-defense transient-failure state: Dhizuku availability
 * failures and the run of successful checks since the last failure.
 *
 * Both counters are protected values (encrypted and MAC'd, recorded in the
 * manifest), so editing or deleting them in the preferences file reads as
 * tampering instead of quietly resetting the outage count.
 *
 * Failures are not cleared by a single successful check: they are cleared only
 * after [SUCCESSES_TO_CLEAR] successes in a row. A Device Owner that answers
 * now and then while mostly unreachable still reaches the alarm threshold.
 *
 * Every read-modify-write is serialized on [counterLock], shared by every store
 * instance in the process, so concurrent components (the watchdog audit loop,
 * broadcast receivers) cannot interleave and lose updates.
 */
internal class SelfDefenseStateStore(
    private val prefs: SharedPreferences,
    private val store: ProtectedPrefsStore
) {
    companion object {
        private const val KEY_DHIZUKU_FAILURES = "dhizuku_failures"
        private const val KEY_DHIZUKU_SUCCESSES = "dhizuku_successes"
        private const val KEY_DHIZUKU_OUTAGE = "dhizuku_outage"
        private const val KEY_CLOCK_BASELINE = "clock_baseline"

        /** The plain-preferences counter used before the value was protected. */
        private const val LEGACY_KEY_DHIZUKU_FAILURES = "dhizuku_consecutive_failures"

        /** Successful checks in a row that clear the failure count. */
        const val SUCCESSES_TO_CLEAR = 3

        private val counterLock = Any()
    }

    init {
        if (prefs.contains(LEGACY_KEY_DHIZUKU_FAILURES)) {
            prefs.edit { remove(LEGACY_KEY_DHIZUKU_FAILURES) }
        }
    }

    /**
     * Dhizuku availability failures since the failure count was last cleared,
     * used to require a sustained loss before the device-protection alarm can
     * fire (transient binder flakes at boot or wake must not alarm).
     */
    fun getDhizukuConsecutiveFailures(): Int = store.protectedGetInt(KEY_DHIZUKU_FAILURES, 0)

    /** Failures since the last successful check: the length of the current outage. */
    fun getDhizukuOutageLength(): Int = store.protectedGetInt(KEY_DHIZUKU_OUTAGE, 0)

    /** Counts one failed check; 0, storing nothing, when the counts cannot be read now. */
    fun incrementDhizukuFailures(): Int {
        synchronized(counterLock) {
            val (failures, outage) = ProtectedPrefsStore.readNow {
                getDhizukuConsecutiveFailures() to getDhizukuOutageLength()
            } ?: return 0
            val count = failures + 1
            store.protectedPutAll(
                listOf(
                    KEY_DHIZUKU_FAILURES to count.toString(),
                    KEY_DHIZUKU_SUCCESSES to "0",
                    KEY_DHIZUKU_OUTAGE to (outage + 1).toString()
                )
            )
            return count
        }
    }

    /** The stored clock baseline record, or null when none has been saved. */
    fun getClockBaseline(): String? = store.protectedGetString(KEY_CLOCK_BASELINE, "").ifEmpty { null }

    fun setClockBaseline(record: String) {
        store.protectedPutString(KEY_CLOCK_BASELINE, record)
    }

    /**
     * Records a successful availability check. The failure count is cleared
     * only once [SUCCESSES_TO_CLEAR] successes have been seen in a row.
     */
    fun recordDhizukuSuccess() {
        synchronized(counterLock) {
            if (getDhizukuConsecutiveFailures() == 0) return
            val stored = ProtectedPrefsStore.readNow { store.protectedGetInt(KEY_DHIZUKU_SUCCESSES, 0) } ?: return
            val successes = stored + 1
            if (successes >= SUCCESSES_TO_CLEAR) {
                clear()
            } else {
                store.protectedPutAll(
                    listOf(KEY_DHIZUKU_SUCCESSES to successes.toString(), KEY_DHIZUKU_OUTAGE to "0")
                )
            }
        }
    }

    /** Clears the self-defense transient-failure state. */
    fun reset() {
        synchronized(counterLock) { clear() }
    }

    private fun clear() {
        store.removeProtected(KEY_DHIZUKU_FAILURES, KEY_DHIZUKU_SUCCESSES, KEY_DHIZUKU_OUTAGE)
    }
}
